"use client";

import { Activity } from "lucide-react";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@/components/ui/accordion";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartLegend, ChartLegendContent, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia } from "@/components/ui/empty";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Skeleton } from "@/components/ui/skeleton";
import { replayTime, type TimelineBucket } from "@/lib/moat";
import { useMoat } from "@/lib/use-moat";

const chartConfig = { flows: { label: "Flows", color: "var(--chart-1)" }, alerts: { label: "Alerts", color: "var(--chart-2)" } };

function chartRows(buckets: TimelineBucket[]) {
  if (!buckets.length) return [];
  const first = Date.parse(buckets[0].start_at);
  const stride = Date.parse(buckets[0].end_at) - first;
  const last = Date.parse(buckets[buckets.length - 1].start_at);
  const byTime = new Map(buckets.map(bucket => [Date.parse(bucket.start_at), bucket]));
  return Array.from({ length: Math.min(32, Math.floor((last - first) / stride) + 1) }, (_, index) => {
    const stamp = first + index * stride;
    const entry = byTime.get(stamp);
    return { at: new Date(stamp).toISOString(), flows: entry?.flows ?? 0, alerts: entry?.alerts ?? 0 };
  });
}

export function TrafficChart({ runId, through, host, revision }: { runId?: string; through?: string; host?: string; revision: number }) {
  const path = runId && through ? `replays/${runId}/timeline?${new URLSearchParams({ through, ...(host ? { host_id: host } : {}) })}` : null;
  const result = useMoat<TimelineBucket[]>(path, revision);
  const rows = chartRows(result?.data ?? []);
  const dayScale = rows.length > 1 && Date.parse(rows.at(-1)!.at) - Date.parse(rows[0].at) >= 86_400_000;
  return <Card>
    <CardHeader>
      <CardTitle>Traffic timeline</CardTitle>
      <CardDescription>{host ?? "All hosts"}{through && ` · Through ${replayTime(through)} UTC`}</CardDescription>
    </CardHeader>
    <CardContent>
      {result?.error && <p role="status" className="mb-2 text-sm text-destructive">{result.error}</p>}
      {path && !result ? <Skeleton className="h-48 w-full" /> : rows.length ? <>
        <ChartContainer config={chartConfig} className="h-52 w-full aspect-auto">
          <BarChart accessibilityLayer data={rows} margin={{ left: 0, right: 4 }}>
            <CartesianGrid vertical={false} />
            <XAxis dataKey="at" tickLine={false} axisLine={false} minTickGap={22}
              tickFormatter={value => dayScale ? replayTime(value).slice(0, 6) : value.slice(11, 16)} />
            <YAxis width={34} allowDecimals={false} tickLine={false} axisLine={false} />
            <ChartTooltip content={<ChartTooltipContent labelFormatter={value => `${replayTime(String(value))} UTC`} />} />
            <ChartLegend content={<ChartLegendContent />} />
            <Bar dataKey="flows" fill="var(--color-flows)" radius={[3, 3, 0, 0]} maxBarSize={34} isAnimationActive={false} />
            <Bar dataKey="alerts" fill="var(--color-alerts)" radius={[3, 3, 0, 0]} maxBarSize={34} isAnimationActive={false} />
          </BarChart>
        </ChartContainer>
        <Accordion type="single" collapsible>
          <AccordionItem value="timeline">
            <AccordionTrigger>Timeline data</AccordionTrigger>
            <AccordionContent>
              <Table>
                <TableHeader><TableRow><TableHead>Replay time (UTC)</TableHead><TableHead>Flows</TableHead><TableHead>Alerts</TableHead></TableRow></TableHeader>
                <TableBody>{rows.map(row => <TableRow key={row.at}><TableCell>{replayTime(row.at)}</TableCell><TableCell>{row.flows}</TableCell><TableCell>{row.alerts}</TableCell></TableRow>)}</TableBody>
              </Table>
            </AccordionContent>
          </AccordionItem>
        </Accordion>
      </> : <Empty className="border">
        <EmptyHeader>
          <EmptyMedia variant="icon"><Activity /></EmptyMedia>
          <EmptyDescription>{runId ? "No flows are visible in this window." : "Start a replay to see recorded traffic."}</EmptyDescription>
        </EmptyHeader>
      </Empty>}
    </CardContent>
  </Card>;
}
