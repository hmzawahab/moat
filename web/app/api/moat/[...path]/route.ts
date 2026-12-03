import { createHmac, randomUUID } from "node:crypto";
import { NextRequest, NextResponse } from "next/server";

const rules = [
  ["GET", /^model\/status$|^replays\/current$/, "read", []],
  ["GET", /^replays\/[0-9a-f]{32}\/timeline$/, "read", ["through", "host_id"]],
  ["GET", /^alerts$/, "read", ["run_id", "through", "limit", "offset", "severity"]],
  ["GET", /^alerts\/alert-[0-9a-f]{32}$|^flows\/flow-[0-9a-f]{32}$/, "read", ["run_id", "through"]],
  ["POST", /^replays$|^replays\/[0-9a-f]{32}\/commands$/, "replay", []],
  ["GET", /^investigations$/, "investigation", ["run_id", "alert_id"]],
  ["POST", /^investigate$/, "workflow", []],
  ["GET", /^audit$|^simulated-blocks$/, "analyst", ["run_id"]],
  ["GET", /^adaptation\/jobs$|^proposals(?:\/[0-9a-f-]{36})?$/, "analyst", []],
  ["POST", /^proposals$/, "analyst", []],
  ["PUT", /^proposals\/[0-9a-f-]{36}\/decision$|^alerts\/alert-[0-9a-f]{32}\/verdict$/, "analyst", []],
] as const;

const cookieName = "moat-preview-session";
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function analystAssertion(secret: string) {
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ typ: "JWT", alg: "HS256" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({
    iss: "moat-dashboard", aud: "moat-analyst-api", sub: "local-analyst", scope: "analyst",
    iat: now, exp: now + 120,
  })).toString("base64url");
  const signingKey = createHmac("sha256", secret).update("moat:analyst-assertion:v1").digest();
  const signature = createHmac("sha256", signingKey).update(`${header}.${payload}`).digest("base64url");
  return `${header}.${payload}.${signature}`;
}

async function proxy(request: NextRequest, context: { params: Promise<{ path: string[] }> }) {
  const origin = process.env.MOAT_PUBLIC_ORIGIN;
  if (process.env.MOAT_LOCAL_PREVIEW !== "1" || !origin ||
      !["localhost", "127.0.0.1", "[::1]"].includes(new URL(origin).hostname) ||
      request.headers.get("host") !== new URL(origin).host) {
    return NextResponse.json({ detail: "The local preview is unavailable on this origin." }, { status: 403 });
  }
  if (request.method !== "GET" && request.headers.get("origin") !== origin) {
    return NextResponse.json({ detail: "Use the dashboard to submit this action." }, { status: 403 });
  }
  const path = (await context.params).path.join("/");
  const rule = rules.find(([method, pattern]) => request.method === method && pattern.test(path));
  if (!rule) return NextResponse.json({ detail: "Unknown dashboard request." }, { status: 404 });
  const [, , scope, parameters] = rule;

  const currentSession = request.cookies.get(cookieName)?.value;
  const sessionId = currentSession && uuid.test(currentSession) ? currentSession : randomUUID();
  const query = new URLSearchParams(request.nextUrl.search);
  const allowed = new Set<string>(parameters);
  for (const key of query.keys()) {
    if (!allowed.has(key) || query.getAll(key).length !== 1) {
      return NextResponse.json({ detail: "Unexpected dashboard query parameter." }, { status: 400 });
    }
  }
  if (scope === "investigation") query.set("session_id", sessionId);
  const backend = scope === "workflow" ? process.env.MOAT_INTERNAL_INVESTIGATION : process.env.MOAT_INTERNAL_API;
  const credential = {
    read: ["X-Moat-Read-Token", process.env.MOAT_READ_TOKEN],
    replay: ["X-Moat-Replay-Token", process.env.MOAT_REPLAY_TOKEN],
    investigator: ["X-Moat-Investigation-Token", process.env.MOAT_INVESTIGATION_TOKEN],
    analyst: ["X-Moat-Analyst-Assertion", process.env.MOAT_ANALYST_TOKEN],
  }[scope === "workflow" || scope === "investigation" ? "investigator" : scope];
  if (!backend || !credential[1]) {
    return NextResponse.json({ detail: "This dashboard service is unavailable." }, { status: 503 });
  }

  let body: string | undefined;
  if (request.method !== "GET") {
    body = await request.text();
    if (Buffer.byteLength(body) > 4096) return NextResponse.json({ detail: "Request is too large." }, { status: 413 });
    try {
      const value: unknown = JSON.parse(body);
      if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error();
      if (scope === "workflow") body = JSON.stringify({ ...value, session_id: sessionId });
    } catch {
      return NextResponse.json({ detail: "Request must be a JSON object." }, { status: 400 });
    }
  }

  try {
    const response = await fetch(`${backend}/v1/${path}?${query}`, {
      method: request.method,
      headers: {
        [credential[0]!]: scope === "analyst" ? analystAssertion(credential[1]) : credential[1],
        "Content-Type": "application/json",
      },
      body, cache: "no-store", signal: AbortSignal.timeout(scope === "workflow" ? 60_000 : 6_000),
    });
    const value = await response.json();
    const result = NextResponse.json(response.status >= 500 ? { detail: "The dashboard service is temporarily unavailable." } : value,
      { status: response.status, headers: { "Cache-Control": "no-store" } });
    if (sessionId !== currentSession) result.cookies.set(cookieName, sessionId, { httpOnly: true, sameSite: "strict", path: "/" });
    return result;
  } catch {
    return NextResponse.json({ detail: "The dashboard service could not be reached. Try again." }, { status: 502 });
  }
}

export const GET = proxy;
export const POST = proxy;
export const PUT = proxy;
