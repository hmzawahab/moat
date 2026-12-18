"use client";

import { useEffect, useRef, useState } from "react";
import { Check, ShieldBan } from "lucide-react";
import { Alert as Notice, AlertDescription } from "@/components/ui/alert";
import {
  AlertDialog, AlertDialogCancel, AlertDialogContent, AlertDialogDescription,
  AlertDialogFooter, AlertDialogHeader, AlertDialogTitle, AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useMoat } from "@/lib/use-moat";
import { explain, replayTime, write, type Alert, type AuditEvent, type Candidate, type Model, type Proposal, type SimulatedBlock } from "@/lib/moat";

function useClock() {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 3000);
    return () => clearInterval(timer);
  }, []);
  return now;
}

function ProposalReview({ plan, now, update }: { plan: Proposal; now: number; update: (plan: Proposal) => void }) {
  const [open, setOpen] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const title = plan.kind === "block_host" ? `Simulated block for ${plan.args.host_id}`
    : plan.kind === "train" ? "Evaluate detector candidate" : "Promote detector candidate";
  const expired = Date.parse(plan.expires_at) <= now;
  async function decide(choice: "approve" | "reject") {
    setPending(true);
    setError("");
    try {
      const result = await write<Proposal>(`proposals/${plan.proposal_id}/decision`, "PUT", { choice, preview: plan.preview });
      setOpen(false);
      update(result);
    } catch (error) { setError(explain(error)); }
    finally { setPending(false); }
  }
  return <div className="space-y-3 rounded-lg border p-3">
    <div className="flex items-center justify-between gap-2"><p className="text-sm font-medium">{title}</p>
      {plan.decision && <Badge variant={plan.decision === "approve" ? "default" : "secondary"}>
        {plan.decision === "approve" ? "Approved" : "Rejected"}</Badge>}</div>
    {plan.args.effect && <p className="text-xs text-muted-foreground">{plan.args.effect}</p>}
    {plan.args.evaluation && <Table>
      <TableHeader><TableRow><TableHead>Detector</TableHead><TableHead>Recall</TableHead><TableHead>False positives</TableHead></TableRow></TableHeader>
      <TableBody>{(["baseline", "candidate"] as const).map(kind => {
        const metrics = plan.args.evaluation![kind];
        return <TableRow key={kind}><TableCell>{kind === "baseline" ? "Active" : "Candidate"}</TableCell>
          <TableCell>{(metrics.recall * 100).toFixed(2)}%</TableCell><TableCell>{(metrics.false_positive_rate * 100).toFixed(2)}%</TableCell></TableRow>;
      })}</TableBody>
    </Table>}
    {plan.args.feedback && <p className="text-xs text-muted-foreground">{plan.args.feedback.length} reviewed {plan.args.feedback.length === 1 ? "flow" : "flows"}</p>}
    {!plan.decision && (expired ? <p role="status" className="text-xs text-muted-foreground">This preview expired. Request a fresh preview.</p> :
      <AlertDialog open={open} onOpenChange={next => { if (!pending) setOpen(next); }}>
        <AlertDialogTrigger asChild><Button size="sm" variant="outline">Review proposal</Button></AlertDialogTrigger>
        <AlertDialogContent className="max-h-[calc(100dvh-2rem)] w-[calc(100%-2rem)] overflow-y-auto data-[size=default]:sm:max-w-lg">
          <AlertDialogHeader><AlertDialogTitle>{title}</AlertDialogTitle><AlertDialogDescription>
            {plan.args.effect ?? (plan.kind === "train" ? "Evaluate reviewed feedback against frozen validation limits." : "Use this detector for subsequent replay flows.")}
          </AlertDialogDescription></AlertDialogHeader>
          <dl className="grid gap-2 rounded-lg border bg-muted/40 p-3 text-xs">
            {Object.entries({ Replay: plan.run_id, Detector: plan.model_version, Target: plan.args.host_id,
              Alert: plan.args.alert_id, Flow: plan.args.flow_id, Candidate: plan.args.candidate_version,
              Expires: `${replayTime(plan.expires_at)} UTC` }).filter(([, value]) => value).map(([key, value]) =>
              <div key={key} className="grid grid-cols-[5rem_1fr] gap-2"><dt className="text-muted-foreground">{key}</dt><dd className="break-all font-mono">{value}</dd></div>)}
          </dl>
          {plan.args.feedback?.length ? <div className="max-h-40 overflow-auto rounded-lg border p-3 text-xs">
            {plan.args.feedback.map(row => <div key={row.verdict_id} className="flex flex-wrap justify-between gap-1 py-1">
              <code className="break-all">{row.flow_id}</code><span>{row.verdict.replaceAll("_", " ")}</span>
            </div>)}
          </div> : null}
          {error && <Notice variant="destructive"><AlertDescription>{error}</AlertDescription></Notice>}
          <AlertDialogFooter>
            <AlertDialogCancel disabled={pending}>Cancel</AlertDialogCancel>
            <Button disabled={pending} variant="outline" onClick={() => void decide("reject")}>Reject</Button>
            <Button disabled={pending} onClick={() => void decide("approve")}><Check /> Approve</Button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>)}
  </div>;
}

export function CaseDecisions({ alert }: { alert: Alert }) {
  const now = useClock();
  const [plan, setPlan] = useState<Proposal>();
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const [verdict, setVerdict] = useState("");
  const [reason, setReason] = useState("");
  const request = useRef<{ id: string; choice: string; reason: string } | undefined>(undefined);
  async function preview() {
    setPending(true);
    setError("");
    try { setPlan(await write<Proposal>("proposals", "POST", { kind: "block_host", run_id: alert.run_id, alert_id: alert.alert_id })); }
    catch (error) { setError(explain(error)); }
    finally { setPending(false); }
  }
  async function save() {
    if (!verdict) return;
    setError("");
    setMessage("");
    setPending(true);
    const note = reason.trim();
    if (request.current?.choice !== verdict || request.current.reason !== note) {
      request.current = { id: crypto.randomUUID(), choice: verdict, reason: note };
    }
    try {
      const result = await write<{ eligible: boolean }>(`alerts/${alert.alert_id}/verdict`, "PUT", {
        verdict_id: request.current.id, verdict, reason: note || null, model_version: alert.model_version,
      });
      setMessage(result.eligible ? "Verdict saved. Eligible for adaptation." : "Verdict saved for review.");
    } catch (error) { setError(explain(error)); }
    finally { setPending(false); }
  }
  return <div className="space-y-4">
    <Button variant="outline" size="sm" disabled={pending} onClick={() => void preview()}><ShieldBan /> Preview simulated block</Button>
    {plan && <ProposalReview key={plan.proposal_id} plan={plan} now={now} update={setPlan} />}
    <form onSubmit={event => { event.preventDefault(); void save(); }} className="space-y-3 border-t pt-4">
      <FieldGroup className="gap-3">
        <Field>
          <FieldLabel htmlFor="analyst-verdict">Analyst verdict</FieldLabel>
          <NativeSelect id="analyst-verdict" required className="w-full"
            value={verdict} onChange={event => setVerdict(event.target.value)}>
            <NativeSelectOption value="">Choose a verdict</NativeSelectOption>
            <NativeSelectOption value="confirmed">Confirmed</NativeSelectOption>
            <NativeSelectOption value="false_alarm">False alarm</NativeSelectOption>
            <NativeSelectOption value="uncertain">Uncertain</NativeSelectOption>
          </NativeSelect>
        </Field>
        <Field>
          <FieldLabel htmlFor="verdict-reason">Reason (optional)</FieldLabel>
          <Textarea id="verdict-reason" maxLength={320} value={reason} onChange={event => setReason(event.target.value)} />
        </Field>
      </FieldGroup>
      <Button disabled={pending || !verdict} size="sm" type="submit">Save verdict</Button>
    </form>
    {message && <p role="status" className="text-sm text-muted-foreground">{message}</p>}
    {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
  </div>;
}

export function DetectorPanel({ model, refresh, analyst }: { model?: Model; refresh: () => void; analyst: boolean }) {
  const now = useClock();
  const [revision, setRevision] = useState(0);
  const [error, setError] = useState("");
  const jobs = useMoat<Candidate[]>(analyst ? "adaptation/jobs" : null, revision, 3000);
  const plans = useMoat<Proposal[]>(analyst ? "proposals" : null, revision, 3000);
  const ready = new Set(jobs?.data?.filter(job => job.status === "ready").map(job => job.job_id));
  const pending = plans?.data?.filter(plan => !plan.decision &&
    ((plan.kind === "train" && Date.parse(plan.expires_at) > now) ||
      (plan.kind === "promote" && plan.args.job_id && ready.has(plan.args.job_id)))) ?? [];
  const visible = pending.filter((plan, index) => plan.kind !== "promote" ||
    pending.findIndex(other => other.kind === "promote" && other.args.job_id === plan.args.job_id) === index);
  async function renew(plan: Proposal) {
    setError("");
    try {
      await write<Proposal>("proposals", "POST", { kind: "promote", job_id: plan.args.job_id });
      setRevision(value => value + 1);
    } catch (error) { setError(explain(error)); }
  }
  return <div className="grid gap-4">
    <Card><CardHeader><CardTitle>Active detector</CardTitle><CardDescription>{model?.dataset ?? "Detector status unavailable"}</CardDescription></CardHeader>
      {model && <CardContent className="flex flex-wrap gap-8">
        <div><p className="text-xs text-muted-foreground">Version</p><p className="mt-1 break-all font-mono text-sm">{model.model_version}</p></div>
        <div><p className="text-xs text-muted-foreground">Alert threshold</p><p className="mt-1 font-mono text-sm">{model.threshold.toFixed(4)}</p></div>
      </CardContent>}
    </Card>
    {analyst && <Card><CardHeader><CardTitle>Adaptation</CardTitle><CardDescription>Review candidate training and promotion proposals.</CardDescription></CardHeader>
      <CardContent className="space-y-3">
        {(jobs?.error || plans?.error || error) && <p role="alert" className="text-sm text-destructive">{jobs?.error ?? plans?.error ?? error}</p>}
        {jobs?.data?.length ? <Table><TableHeader><TableRow><TableHead>Candidate</TableHead><TableHead>Status</TableHead><TableHead>Evaluation</TableHead></TableRow></TableHeader>
          <TableBody>{jobs.data.map(job => <TableRow key={job.job_id}><TableCell className="font-mono text-xs">{job.version ?? job.job_id}</TableCell>
            <TableCell><Badge variant="secondary">{job.status}</Badge></TableCell><TableCell className="max-w-72 whitespace-normal">{job.result?.reason ?? job.result?.method ?? "—"}</TableCell></TableRow>)}</TableBody>
        </Table> : null}
        {visible.length ? visible.map(plan => <div key={plan.proposal_id} className="space-y-2">
          <ProposalReview plan={plan} now={now} update={() => { setRevision(value => value + 1); refresh(); }} />
          {plan.kind === "promote" && Date.parse(plan.expires_at) <= now &&
            <Button size="sm" variant="outline" onClick={() => void renew(plan)}>Refresh promotion preview</Button>}
        </div>) : <p className="text-sm text-muted-foreground">No proposals are awaiting review.</p>}
      </CardContent>
    </Card>}
  </div>;
}

export function AuditPanel({ runId, revision }: { runId?: string; revision: number }) {
  const events = useMoat<AuditEvent[]>(runId ? `audit?run_id=${runId}` : null, revision);
  const blocks = useMoat<SimulatedBlock[]>(runId ? `simulated-blocks?run_id=${runId}` : null, revision);
  return <div className="grid gap-4 xl:grid-cols-[2fr_3fr]">
    <Card><CardHeader><CardTitle>Simulated blocklist</CardTitle></CardHeader><CardContent>
      <Table><TableHeader><TableRow><TableHead>Host</TableHead><TableHead>Analyst</TableHead></TableRow></TableHeader>
        <TableBody>{blocks?.data?.map(block => <TableRow key={block.host_id}><TableCell>{block.host_id}</TableCell><TableCell>{block.actor}</TableCell></TableRow>)}</TableBody>
      </Table>
      {!blocks?.data?.length && <p className="mt-3 text-sm text-muted-foreground">{blocks?.error ?? "No hosts marked in this replay."}</p>}
    </CardContent></Card>
    <Card><CardHeader><CardTitle>Decision history</CardTitle></CardHeader><CardContent>
      <Table><TableHeader><TableRow><TableHead>Event</TableHead><TableHead>Actor</TableHead><TableHead>Target</TableHead><TableHead>Time (UTC)</TableHead></TableRow></TableHeader>
        <TableBody>{events?.data?.map(event => <TableRow key={event.audit_id}><TableCell className="capitalize">{event.event.replaceAll("_", " ")}</TableCell>
          <TableCell>{event.actor}</TableCell><TableCell className="max-w-32 truncate">{String(event.details.host_id ?? event.details.alert_id ?? event.details.candidate_version ?? "—")}</TableCell>
          <TableCell>{replayTime(event.created_at)}</TableCell></TableRow>)}</TableBody>
      </Table>
      {!events?.data?.length && <p className="mt-3 text-sm text-muted-foreground">{events?.error ?? "No decisions recorded in this replay."}</p>}
    </CardContent></Card>
  </div>;
}
