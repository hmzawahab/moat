"use client";

import { useState } from "react";
import { ArrowRight, ExternalLink, Search, SendHorizontal } from "lucide-react";
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@/components/ui/accordion";
import { Alert as Notice, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Field, FieldLabel } from "@/components/ui/field";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { CaseDecisions } from "@/components/decisions";
import { useMoat } from "@/lib/use-moat";
import { explain, replayTime, write, type Alert, type Flow, type Investigation } from "@/lib/moat";

export function Severity({ severity }: { severity: Alert["severity"] }) {
  const color = severity === "high" ? "bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-200"
    : severity === "medium" ? "bg-amber-100 text-amber-900 dark:bg-amber-950 dark:text-amber-200"
    : "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-200";
  return <Badge variant="secondary" className={`capitalize ${color}`}>{severity}</Badge>;
}

export function CasePanel({ alert, through, close, analyst }: {
  alert?: Alert; through?: string; close: () => void; analyst: boolean;
}) {
  if (!alert || !through) return <Card className="h-full">
    <CardContent>
      <Empty>
        <EmptyHeader>
          <EmptyMedia variant="icon"><Search /></EmptyMedia>
          <EmptyTitle>Case review</EmptyTitle>
          <EmptyDescription>Select an alert to open its evidence.</EmptyDescription>
        </EmptyHeader>
      </Empty>
    </CardContent>
  </Card>;
  return <Card className="min-w-0">
    <CardHeader>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div><CardTitle className="text-lg">{alert.host_id}</CardTitle>
          <CardDescription className="mt-1">Score {alert.score.toFixed(3)} · {replayTime(alert.event_time)} UTC</CardDescription></div>
        <div className="flex items-center gap-2"><Severity severity={alert.severity} />
          <Button size="sm" variant="ghost" onClick={close}>Clear</Button></div>
      </div>
      <code className="break-all text-xs text-muted-foreground">{alert.alert_id}</code>
    </CardHeader>
    <CardContent>
      <Tabs key={alert.alert_id} defaultValue={analyst ? "investigation" : "evidence"}>
        <TabsList className="max-w-full">{analyst && <TabsTrigger value="investigation">Investigation</TabsTrigger>}
          <TabsTrigger value="evidence">Evidence</TabsTrigger>{analyst && <TabsTrigger value="decisions">Decisions</TabsTrigger>}</TabsList>
        {analyst && <TabsContent value="investigation" className="mt-3"><InvestigationPanel alert={alert} through={through} /></TabsContent>}
        <TabsContent value="evidence" className="mt-3"><FlowPanel runId={alert.run_id} through={through} flowId={alert.flow_id} /></TabsContent>
        {analyst && <TabsContent value="decisions" className="mt-3"><CaseDecisions alert={alert} /></TabsContent>}
      </Tabs>
    </CardContent>
  </Card>;
}

function FlowPanel({ runId, through, flowId }: { runId: string; through: string; flowId: string }) {
  const flow = useMoat<Flow>(`flows/${flowId}?${new URLSearchParams({ run_id: runId, through })}`);
  if (flow?.error) return <p role="status" className="text-sm text-destructive">{flow.error}</p>;
  if (!flow?.data) return <Skeleton className="h-24 w-full" />;
  const data = flow.data;
  return <div className="space-y-3 rounded-lg border bg-muted/30 p-3">
    <div className="flex flex-wrap items-center gap-2 text-sm"><span>{data.source_host_id}</span><ArrowRight className="size-4" /><span>{data.destination_host_id}</span></div>
    <p className="break-all font-mono text-xs text-muted-foreground">{data.flow_id}</p>
    <dl className="grid grid-cols-2 gap-x-3 gap-y-2 text-xs">
      {Object.entries(data.features).map(([key, value]) => <div key={key} className="min-w-0">
        <dt className="capitalize text-muted-foreground">{key.replaceAll("_", " ")}</dt>
        <dd className="font-mono">{value.toLocaleString("en-US", { maximumFractionDigits: 2 })}</dd>
      </div>)}
    </dl>
  </div>;
}

function InvestigationPanel({ alert, through }: { alert: Alert; through: string }) {
  const [draft, setDraft] = useState("");
  const [recent, setRecent] = useState<Investigation[]>([]);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const history = useMoat<Investigation[]>(`investigations?${new URLSearchParams({ run_id: alert.run_id, alert_id: alert.alert_id })}`);
  const results = [...recent, ...(history?.data ?? []).filter(value => !recent.some(item => item.scope.case_id === value.scope.case_id))].reverse();
  async function investigate(question?: string) {
    setPending(true);
    setError("");
    try {
      const result = await write<Investigation>("investigate", "POST", {
        run_id: alert.run_id, alert_id: alert.alert_id, through, question: question ?? null,
      });
      setRecent(previous => [result, ...previous]);
      if (question) setDraft("");
    } catch (error) { setError(explain(error)); }
    finally { setPending(false); }
  }
  return <div className="space-y-3">
    <Button variant={results.length ? "outline" : "default"} size="sm" disabled={pending || !history} onClick={() => void investigate()}>
      <Search /> {results.length ? "Run investigation again" : "Investigate alert"}
    </Button>
    {pending && <p role="status" className="text-sm text-muted-foreground">Gathering archived evidence and references…</p>}
    {(history?.error || error) && <Notice variant="destructive"><AlertDescription>{error || history?.error}</AlertDescription></Notice>}
    {results.map(result => <InvestigationResult key={result.scope.case_id} result={result} runId={alert.run_id} />)}
    {results.length > 0 && <form className="space-y-2" onSubmit={event => { event.preventDefault(); if (draft.trim()) void investigate(draft.trim()); }}>
      <Field>
        <FieldLabel htmlFor="host-history-question">Ask about host history</FieldLabel>
        <Textarea id="host-history-question" placeholder="What changed for this host?" maxLength={320}
          value={draft} onChange={event => setDraft(event.target.value)} />
      </Field>
      <Button size="sm" type="submit" disabled={pending || !draft.trim()}><SendHorizontal /> Send follow-up</Button>
    </form>}
  </div>;
}

function InvestigationResult({ result, runId }: { result: Investigation; runId: string }) {
  const [flowId, setFlowId] = useState("");
  return <div className="space-y-2 border-t pt-3">
    {result.question && <p className="ml-6 rounded-lg bg-muted px-3 py-2 text-sm">{result.question}</p>}
    <Card size="sm"><CardContent className="space-y-3 text-sm">
      <div className="flex flex-wrap items-center gap-2"><Badge variant="outline" className="capitalize">{result.assessment.verdict.replaceAll("_", " ")}</Badge>
        {result.provider_model && !result.reason && <span className="break-all text-xs text-muted-foreground">{result.provider_model}</span>}</div>
      {result.reason && <p role="status" className="text-xs text-muted-foreground">{result.reason}</p>}
      <p className="leading-relaxed">{result.assessment.summary}</p>
      <p className="text-xs text-muted-foreground">Suggested action · {result.assessment.disposition.replaceAll("_", " ")}</p>
      <p className="text-xs leading-relaxed text-muted-foreground">{result.coverage}</p>
      {result.evidence_ids.length > 0 && <div className="space-y-2">
        <NativeSelect aria-label="Open flow evidence" size="sm" value={flowId} onChange={event => setFlowId(event.target.value)} className="w-full">
          <NativeSelectOption value="">Open flow evidence</NativeSelectOption>
          {result.evidence_ids.map(id => <NativeSelectOption key={id}>{id}</NativeSelectOption>)}
        </NativeSelect>
        {flowId && <FlowPanel runId={runId} flowId={flowId} through={result.scope.through} />}
      </div>}
      {(result.sources.length > 0 || result.trace.length > 0) && <Accordion type="multiple">
        {result.sources.length > 0 && <AccordionItem value="references">
          <AccordionTrigger>References</AccordionTrigger>
          <AccordionContent>
            <ul className="space-y-2 text-xs">{result.sources.map(source => {
              const name = `${source.source_id} · ${source.title}`;
              return <li key={source.source_id}>
                {source.url.startsWith("https://attack.mitre.org/techniques/") ?
                  <a className="inline-flex items-center gap-1" href={source.url} target="_blank" rel="noreferrer">{name}<ExternalLink size={12} /></a> : name}
                {result.assessment.source_ids.includes(source.source_id) && <span className="ml-1 text-muted-foreground">· cited</span>}
              </li>;
            })}</ul>
          </AccordionContent>
        </AccordionItem>}
        {result.trace.length > 0 && <AccordionItem value="activity">
          <AccordionTrigger>Investigation activity</AccordionTrigger>
          <AccordionContent>
            <ul className="space-y-1 text-xs text-muted-foreground">{result.trace.map((item, index) =>
              <li key={`${item.at}-${index}`}>{replayTime(item.at)} UTC · {item.tool} · {item.detail}</li>)}</ul>
          </AccordionContent>
        </AccordionItem>}
      </Accordion>}
    </CardContent></Card>
  </div>;
}
