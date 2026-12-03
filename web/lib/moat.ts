export type Replay = {
  run_id: string; status: string; dataset: string; model_version: string;
  total_flows: number; processed: number; observed_at: string | null;
};

export type Model = { dataset: string; model_version: string; threshold: number };
export type Alert = {
  alert_id: string; host_id: string; flow_id: string; run_id: string;
  severity: "high" | "medium" | "low"; event_time: string; score: number; model_version: string;
};
export type TimelineBucket = { start_at: string; end_at: string; flows: number; alerts: number };
export type Flow = { flow_id: string; source_host_id: string; destination_host_id: string; event_time: string; features: Record<string, number> };
export type Investigation = {
  scope: { case_id: string; through: string };
  question: string | null;
  reason: string | null;
  coverage: string;
  provider_model: string | null;
  evidence_ids: string[];
  assessment: { verdict: string; severity: string; summary: string; disposition: string; source_ids: string[] };
  sources: { source_id: string; title: string; url: string }[];
  trace: { tool: string; at: string; detail: string; status: string }[];
};

export type Metrics = { recall: number; false_positive_rate: number };
export type Candidate = { job_id: string; version: string | null; status: string; result: null | { reason?: string; method?: string } };
export type Proposal = {
  proposal_id: string; kind: "block_host" | "train" | "promote";
  model_version: string; run_id: string; preview: string;
  expires_at: string; decision: "approve" | "reject" | null; decided_by: string | null;
  args: { host_id?: string; alert_id?: string; flow_id?: string; effect?: string; candidate_version?: string; job_id?: string;
    feedback?: { verdict_id: string; flow_id: string; verdict: string }[];
    evaluation?: { baseline: Metrics; candidate: Metrics; minimum_recall: number; maximum_false_positive_rate: number };
  };
};
export type SimulatedBlock = { host_id: string; actor: string; created_at: string };
export type AuditEvent = { audit_id: number; event: string; actor: string; created_at: string; details: Record<string, unknown> };

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const result = await fetch(`/api/moat/${path}`, { cache: "no-store", ...init,
    headers: { "Content-Type": "application/json", ...init?.headers },
  });
  const value = await result.json();
  if (!result.ok) throw new Error(typeof value.detail === "string" ? value.detail : "The request could not be completed.");
  return value;
}

export function write<T>(path: string, method: "POST" | "PUT", value: object) {
  return api<T>(path, { method, body: JSON.stringify(value) });
}

export function replayTime(value: string) {
  return new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", month: "short", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit" }).format(new Date(value));
}

export function explain(error: unknown) {
  return error instanceof Error ? error.message : "The request could not be completed.";
}
