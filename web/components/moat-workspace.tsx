"use client";

import { useEffect, useRef, useState } from "react";
import {
  Activity, ArrowDownUp, ChevronLeft, ChevronRight, CircleDot, Cpu, ListFilter, Logs, Pause,
  LogOut, Play, RefreshCw, RotateCcw, Shield,
} from "lucide-react";
import { Alert as Notice, AlertDescription } from "@/components/ui/alert";
import { Breadcrumb, BreadcrumbItem, BreadcrumbList, BreadcrumbPage, BreadcrumbSeparator } from "@/components/ui/breadcrumb";
import { ButtonGroup } from "@/components/ui/button-group";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Separator } from "@/components/ui/separator";
import {
  Sidebar, SidebarContent, SidebarGroup, SidebarHeader, SidebarInset, SidebarMenu,
  SidebarMenuButton, SidebarMenuItem, SidebarProvider, SidebarTrigger, useSidebar,
} from "@/components/ui/sidebar";
import { TooltipProvider } from "@/components/ui/tooltip";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Progress } from "@/components/ui/progress";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { CasePanel, Severity } from "@/components/case-panel";
import { AuditPanel, DetectorPanel } from "@/components/decisions";
import { LiveMonitoring } from "@/components/live-monitoring";
import { ThemeMenu } from "@/components/theme-menu";
import { TrafficChart } from "@/components/traffic-chart";
import { explain, replayTime, write, type Alert, type Model, type Replay } from "@/lib/moat";
import { useMoat } from "@/lib/use-moat";

const sections = [
  { name: "Alert queue", icon: Activity },
  { name: "Live monitoring", icon: CircleDot },
  { name: "Detector", icon: Cpu },
  { name: "Audit", icon: Logs },
] as const;
type Section = typeof sections[number]["name"];
type Selection = { alert: Alert; through: string };

export function MoatWorkspace({ role, hosted, sidebarOpen, liveEnabled }: {
  role: "analyst" | "viewer"; hosted: boolean; sidebarOpen: boolean; liveEnabled: boolean;
}) {
  const analyst = role === "analyst";
  const [section, setSection] = useState<Section>("Alert queue");
  const [revision, setRevision] = useState(0);
  const [selection, setSelection] = useState<Selection>();
  const [filter, setFilter] = useState("");
  const [page, setPage] = useState<{ runId: string; offset: number }>();
  const [pending, setPending] = useState(false);
  const [actionError, setActionError] = useState("");
  const commandIds = useRef(new Map<string, string>());
  const caseRegion = useRef<HTMLDivElement>(null);
  const alertTrigger = useRef<HTMLButtonElement | null>(null);

  const replay = useMoat<Replay | null>("replays/current", revision, 1600);
  const model = useMoat<Model>("model/status", revision, 4000);
  const current = replay?.data;
  const active = selection?.alert.run_id === current?.run_id ? selection : undefined;
  const activeAlertId = active?.alert.alert_id;
  useEffect(() => {
    if (activeAlertId) caseRegion.current?.focus();
  }, [activeAlertId]);
  const through = active?.through ?? current?.observed_at ?? undefined;
  const offset = page?.runId === current?.run_id ? page?.offset ?? 0 : 0;
  const pageSize = 10;
  const triage = section === "Alert queue";
  const monitoring = section === "Live monitoring";
  const args = new URLSearchParams({ limit: String(pageSize), offset: String(offset) });
  if (current && through) { args.set("run_id", current.run_id); args.set("through", through); }
  if (filter) args.set("severity", filter);
  const alerts = useMoat<{ items: Alert[]; next_offset?: number }>(triage && current && through ? `alerts?${args}` : null, revision);
  const rows = alerts?.data?.items ?? [];

  function refresh() {
    if (active && current?.observed_at) setSelection({ ...active, through: current.observed_at });
    setRevision(previous => previous + 1);
  }

  async function command(action: "start" | "reset" | "pause" | "resume") {
    if (action !== "start" && !current) return;
    setPending(true);
    setActionError("");
    const key = `${current?.run_id ?? "new"}:${action}`;
    const requestId = commandIds.current.get(key) ?? crypto.randomUUID();
    commandIds.current.set(key, requestId);
    try {
      await write<Replay>(action === "start" ? "replays" : `replays/${current!.run_id}/commands`, "POST",
        { request_id: requestId, ...(action !== "start" ? { action } : {}) });
      commandIds.current.delete(key);
      if (action === "reset" || action === "start") { setSelection(undefined); setPage(undefined); }
      setRevision(previous => previous + 1);
    } catch (error) { setActionError(explain(error)); }
    finally { setPending(false); }
  }

  return <TooltipProvider>
    <SidebarProvider defaultOpen={sidebarOpen}>
      <WorkspaceSidebar section={section} analyst={analyst} liveEnabled={liveEnabled} select={setSection} />
      <SidebarInset id="main" className="min-w-0">
        <header className="flex min-h-14 items-center justify-between gap-2 border-b px-4 sm:px-7">
          <div className="flex min-w-0 items-center gap-2">
            <SidebarTrigger aria-label="Toggle sidebar" />
            <Separator orientation="vertical" className="mr-1 data-[orientation=vertical]:h-4" />
            <Breadcrumb aria-label="Current section">
              <BreadcrumbList>
                <BreadcrumbItem className="hidden sm:inline-flex">Workspace</BreadcrumbItem>
                <BreadcrumbSeparator className="hidden sm:block" />
                <BreadcrumbItem><BreadcrumbPage>{section}</BreadcrumbPage></BreadcrumbItem>
              </BreadcrumbList>
            </Breadcrumb>
          </div>
          <div className="flex shrink-0 items-center gap-1"><ThemeMenu />{hosted && <SignOut />}</div>
        </header>
        <div className="mx-auto w-full max-w-[1500px] space-y-5 p-4 sm:p-7">
          {monitoring ? <LiveMonitoring /> : <>
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div><h1 className="text-3xl font-semibold tracking-tight sm:text-4xl">{section}</h1>
              <p className="mt-1 text-sm text-muted-foreground">{model?.data?.dataset ?? "Archived network flows"}</p></div>
            <div className="flex flex-wrap items-center gap-2">
              <Button variant="outline" size="sm" onClick={refresh}><RefreshCw /> Refresh</Button>
              {analyst && (current ? <>
                {["running", "paused"].includes(current.status) &&
                  <Button variant="outline" size="sm" disabled={pending} onClick={() => void command(current.status === "running" ? "pause" : "resume")}>
                    {current.status === "running" ? <><Pause /> Pause</> : <><Play /> Resume</>}
                  </Button>}
                <Button size="sm" disabled={pending} onClick={() => void command("reset")}><RotateCcw /> Reset replay</Button>
              </> : <Button size="sm" disabled={pending || replay?.data === undefined} onClick={() => void command("start")}><Play /> Start replay</Button>)}
            </div>
          </div>
          {(replay?.error || model?.error || actionError) && <Notice variant="destructive"><AlertDescription>
            {actionError || replay?.error || model?.error}
          </AlertDescription></Notice>}
          <div className="grid gap-3 sm:grid-cols-3">
            <Metric label="Replay status" icon={CircleDot} value={current ? current.status : "Ready"} detail={current?.observed_at ? `${replayTime(current.observed_at)} UTC` : "Waiting for replay"} />
            <Metric label="Processed flows" icon={ArrowDownUp} value={current ? `${current.processed} / ${current.total_flows}` : "0"}
              progress={current ? 100 * current.processed / current.total_flows : 0} />
            <Metric label="Active detector" icon={Cpu} value={model?.data?.model_version ?? "—"} detail="Random Forest" mono />
          </div>
          {triage && <>
            <TrafficChart runId={current?.run_id} through={through} host={active?.alert.host_id} revision={revision} />
            <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1.22fr)_minmax(0,1fr)]">
              <Card className="min-w-0">
                <CardHeader>
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div><CardTitle>Ranked alerts</CardTitle><CardDescription className="mt-1">Ordered by severity and replay time</CardDescription></div>
                    <div className="flex items-center gap-2 text-muted-foreground"><ListFilter className="size-4" aria-hidden="true" />
                      <NativeSelect aria-label="Filter severity" size="sm"
                        value={filter} onChange={event => { setFilter(event.target.value); setPage(undefined); }}>
                        <NativeSelectOption value="">All severities</NativeSelectOption><NativeSelectOption value="high">High</NativeSelectOption>
                        <NativeSelectOption value="medium">Medium</NativeSelectOption><NativeSelectOption value="low">Low</NativeSelectOption>
                      </NativeSelect></div>
                  </div>
                </CardHeader>
                <CardContent>
                  {alerts?.error && <p role="status" className="mb-2 text-sm text-destructive">{alerts.error}</p>}
                  {current && through && !alerts ? <Skeleton className="h-32 w-full" /> : rows.length ? <Table>
                    <TableHeader><TableRow><TableHead>Host</TableHead><TableHead>Severity</TableHead>
                      <TableHead className="text-right">Score</TableHead><TableHead className="hidden min-[510px]:table-cell">Time (UTC)</TableHead></TableRow></TableHeader>
                    <TableBody>{rows.map(alert => <TableRow key={alert.alert_id} data-state={active?.alert.alert_id === alert.alert_id ? "selected" : undefined}>
                      <TableCell><Button variant="ghost" size="sm" aria-label={`Open ${alert.host_id} alert ${alert.alert_id.slice(-8)}`}
                        className="-ml-2 font-medium" onClick={event => {
                          if (!through) return;
                          alertTrigger.current = event.currentTarget;
                          if (activeAlertId === alert.alert_id) caseRegion.current?.focus();
                          else setSelection({ alert, through });
                        }}>{alert.host_id}</Button></TableCell>
                      <TableCell><Severity severity={alert.severity} /></TableCell>
                      <TableCell className="text-right font-mono text-xs">{alert.score.toFixed(3)}</TableCell>
                      <TableCell className="hidden text-xs text-muted-foreground min-[510px]:table-cell">{replayTime(alert.event_time)}</TableCell>
                    </TableRow>)}</TableBody>
                  </Table> : <Empty className="border">
                    <EmptyHeader>
                      <EmptyMedia variant="icon"><ListFilter /></EmptyMedia>
                      <EmptyTitle>{current ? "No matching alerts" : "No alerts yet"}</EmptyTitle>
                      <EmptyDescription>{current ? "Choose a different severity." : "Start a replay to populate the queue."}</EmptyDescription>
                    </EmptyHeader>
                  </Empty>}
                  {current && (offset > 0 || alerts?.data?.next_offset !== undefined) && <div className="mt-3 flex items-center justify-between gap-2 text-xs text-muted-foreground">
                    <span>Page {Math.floor(offset / pageSize) + 1}</span>
                    <ButtonGroup aria-label="Alert pages">
                      <Button variant="outline" size="icon-sm" aria-label="Previous alerts" disabled={offset === 0}
                        onClick={() => setPage({ runId: current.run_id, offset: Math.max(0, offset - pageSize) })}><ChevronLeft /></Button>
                      <Button variant="outline" size="icon-sm" aria-label="Next alerts" disabled={alerts?.data?.next_offset === undefined}
                        onClick={() => setPage({ runId: current.run_id, offset: offset + pageSize })}><ChevronRight /></Button>
                    </ButtonGroup>
                  </div>}
                </CardContent>
              </Card>
              <div ref={caseRegion} tabIndex={-1} aria-label="Case review" role="region" className="min-w-0 outline-none">
                <CasePanel key={activeAlertId ?? "empty"} alert={active?.alert} through={through}
                  analyst={analyst} close={() => { setSelection(undefined); alertTrigger.current?.focus(); }} />
              </div>
            </div>
          </>}
          {section === "Detector" && <DetectorPanel model={model?.data} refresh={refresh} analyst={analyst} />}
          {section === "Audit" && analyst && <AuditPanel runId={current?.run_id} revision={revision} />}
          </>}
        </div>
      </SidebarInset>
    </SidebarProvider>
  </TooltipProvider>;
}

function WorkspaceSidebar({ section, analyst, liveEnabled, select }: {
  section: Section; analyst: boolean; liveEnabled: boolean; select: (section: Section) => void;
}) {
  const { setOpenMobile } = useSidebar();
  return <Sidebar collapsible="icon">
    <SidebarHeader>
      <SidebarMenu>
        <SidebarMenuItem>
          <div className="flex min-h-8 items-center gap-2.5 overflow-hidden px-1 group-data-[collapsible=icon]:px-0">
            <span className="grid size-8 shrink-0 place-items-center rounded-md bg-sidebar-primary text-sidebar-primary-foreground">
              <Shield className="size-4" aria-hidden="true" />
            </span>
            <span className="font-semibold tracking-tight group-data-[collapsible=icon]:sr-only">Moat</span>
          </div>
        </SidebarMenuItem>
      </SidebarMenu>
    </SidebarHeader>
    <SidebarContent>
      <SidebarGroup>
        <nav aria-label="Workspace sections">
          <SidebarMenu>
            {sections.filter(item => (analyst || item.name !== "Audit") &&
              (liveEnabled || item.name !== "Live monitoring")).map(item =>
              <SidebarMenuItem key={item.name}>
                <SidebarMenuButton isActive={section === item.name} tooltip={item.name}
                  aria-current={section === item.name ? "page" : undefined}
                  aria-label={item.name} onClick={() => { select(item.name); setOpenMobile(false); }}>
                  <item.icon aria-hidden="true" /> <span>{item.name}</span>
                </SidebarMenuButton>
              </SidebarMenuItem>)}
          </SidebarMenu>
        </nav>
      </SidebarGroup>
    </SidebarContent>
  </Sidebar>;
}

function SignOut() {
  return <form action="/api/auth/logout" method="post">
    <Button type="submit" variant="ghost" size="icon" aria-label="Sign out"><LogOut /></Button>
  </form>;
}

function Metric({ label, value, detail, icon: Icon, progress, mono }: {
  label: string; value: string; detail?: string; icon: typeof Cpu; progress?: number; mono?: boolean;
}) {
  return <Card size="sm">
    <CardContent className="space-y-2">
      <div className="flex items-center justify-between gap-2 text-xs font-medium text-muted-foreground"><span>{label}</span><Icon className="size-4" aria-hidden="true" /></div>
      <div title={mono ? value : undefined} className={mono ? "truncate font-mono text-sm font-medium" : "text-xl font-semibold capitalize tracking-tight"}>{value}</div>
      {progress !== undefined ? <Progress value={progress} aria-label="Replay progress" /> : <p className="text-xs text-muted-foreground">{detail}</p>}
    </CardContent>
  </Card>;
}
