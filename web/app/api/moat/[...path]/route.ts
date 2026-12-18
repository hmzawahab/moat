import { createHmac } from "node:crypto";
import { NextRequest, NextResponse } from "next/server";
import { currentUser, previewCookie, sameOrigin, site } from "@/lib/server/access";

const rules = [
  ["GET", /^live\/status$/, "read", []],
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

function analystAssertion(secret: string, subject: string) {
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ typ: "JWT", alg: "HS256" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({
    iss: "moat-dashboard", aud: "moat-analyst-api", sub: subject, scope: "analyst",
    iat: now, exp: now + 120,
  })).toString("base64url");
  const signingKey = createHmac("sha256", secret).update("moat:analyst-assertion:v1").digest();
  const signature = createHmac("sha256", signingKey).update(`${header}.${payload}`).digest("base64url");
  return `${header}.${payload}.${signature}`;
}

async function proxy(request: NextRequest, context: { params: Promise<{ path: string[] }> }) {
  const access = site(request.headers);
  if (!access) {
    return NextResponse.json({ detail: "The dashboard is unavailable on this origin." }, { status: 403 });
  }
  if (request.method !== "GET" && !sameOrigin(request.headers, access.origin)) {
    return NextResponse.json({ detail: "Use the dashboard to submit this action." }, { status: 403 });
  }
  const path = (await context.params).path.join("/");
  if (path === "live/status" && (access.mode !== "local" || !process.env.MOAT_LIVE_CIDR)) {
    return NextResponse.json({ detail: "Live monitoring is unavailable." }, { status: 404 });
  }
  const rule = rules.find(([method, pattern]) => request.method === method && pattern.test(path));
  if (!rule) return NextResponse.json({ detail: "Unknown dashboard request." }, { status: 404 });
  const [, , scope, parameters] = rule;
  const user = await currentUser(access, request.cookies);
  if (!user) return NextResponse.json({ detail: "Sign in to continue." }, { status: 401 });
  if (user.role !== "analyst" && scope !== "read") {
    return NextResponse.json({ detail: "This action requires an analyst account." }, { status: 403 });
  }

  const sessionId = user.sessionId;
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
        [credential[0]!]: scope === "analyst" ? analystAssertion(credential[1], user.subject) : credential[1],
        "Content-Type": "application/json",
      },
      body, cache: "no-store", signal: AbortSignal.timeout(scope === "workflow" ? 60_000 : 6_000),
    });
    const value = await response.json();
    const result = NextResponse.json(response.status >= 500 ? { detail: "The dashboard service is temporarily unavailable." } : value,
      { status: response.status, headers: { "Cache-Control": "no-store" } });
    if (access.mode === "local" && sessionId !== request.cookies.get(previewCookie)?.value) {
      result.cookies.set(previewCookie, sessionId, { httpOnly: true, sameSite: "strict", path: "/" });
    }
    return result;
  } catch {
    return NextResponse.json({ detail: "The dashboard service could not be reached. Try again." }, { status: 502 });
  }
}

export const GET = proxy;
export const POST = proxy;
export const PUT = proxy;
