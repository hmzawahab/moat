"use client";

import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@/components/ui/accordion";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useMoat } from "@/lib/use-moat";

type Flow = { flow_id: string; ended_at: string; bytes: string; packets: string };
type LiveAlert = {
  device: string; window_start: string; total_bytes: string; flow_count: number; evidence: Flow[];
};
type Status = {
  status: "waiting" | "receiving" | "stale";
  last_received_at: string | null;
  threshold: number;
  window_seconds: number;
  alerts: LiveAlert[];
};

const labels = {
  waiting: "Waiting for outbound traffic",
  receiving: "Receiving traffic",
  stale: "No recent traffic received",
};

function time(value: string) {
  return new Date(value).toLocaleString();
}

export function LiveMonitoring() {
  const result = useMoat<Status>("live/status", 0, 5000);
  const status = result?.data;

  return <>
    <h1 className="text-3xl font-semibold tracking-tight sm:text-4xl">Live monitoring</h1>
    {result?.error && <Alert variant="destructive"><AlertDescription>{result.error}</AlertDescription></Alert>}
    {!result && <Skeleton className="h-32 w-full" />}
    {status && <>
      <Card size="sm">
        <CardHeader>
          <CardTitle><span role="status">{labels[status.status]}</span></CardTitle>
          <CardDescription>{status.last_received_at
            ? `Last received ${time(status.last_received_at)}`
            : "Connect your router’s flow exporter to the local collector."}</CardDescription>
        </CardHeader>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Outbound volume alerts</CardTitle>
          <CardDescription>Devices above {status.threshold.toLocaleString()} bytes per minute in the last hour.</CardDescription>
        </CardHeader>
        <CardContent>
          {status.alerts.length === 0 ? <p className="text-muted-foreground">No alerts in this period.</p> :
            <Accordion type="single" collapsible>
              {status.alerts.map(alert => {
                const id = `${alert.device}/${alert.window_start}`;
                return <AccordionItem key={id} value={id}>
                  <AccordionTrigger>
                    <span className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                      <span className="font-mono">{alert.device}</span>
                      <span>{BigInt(alert.total_bytes).toLocaleString()} bytes</span>
                      <span className="text-xs text-muted-foreground">{time(alert.window_start)}</span>
                    </span>
                  </AccordionTrigger>
                  <AccordionContent>
                    <p className="mb-2 text-sm text-muted-foreground">Showing {alert.evidence.length} of {alert.flow_count} contributing records.</p>
                    <Table>
                      <TableHeader><TableRow><TableHead>Flow ended</TableHead>
                        <TableHead className="text-right">Bytes</TableHead><TableHead className="text-right">Packets</TableHead>
                      </TableRow></TableHeader>
                      <TableBody>{alert.evidence.map(flow =>
                        <TableRow key={flow.flow_id}>
                          <TableCell>{time(flow.ended_at)}</TableCell>
                          <TableCell className="text-right">{BigInt(flow.bytes).toLocaleString()}</TableCell>
                          <TableCell className="text-right">{BigInt(flow.packets).toLocaleString()}</TableCell>
                        </TableRow>)}</TableBody>
                    </Table>
                  </AccordionContent>
                </AccordionItem>;
              })}
            </Accordion>}
        </CardContent>
      </Card>
    </>}
  </>;
}
