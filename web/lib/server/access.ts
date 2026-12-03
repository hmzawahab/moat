import "server-only";

import { randomUUID } from "node:crypto";
import { EncryptJWT, jwtDecrypt } from "jose";

export const loginCookie = "__Host-moat-login";
export const sessionCookie = "__Host-moat-session";
export const previewCookie = "moat-preview-session";
export const secureCookie = { httpOnly: true, secure: true, sameSite: "lax", path: "/" } as const;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

type LocalSite = { mode: "local"; origin: URL };
export type HostedSite = { mode: "oidc"; origin: URL; issuer: URL; clientId: string; clientSecret?: string; key: Uint8Array };
type Site = LocalSite | HostedSite;
type CookieSource = { get(name: string): { value: string } | undefined };
type User = { subject: string; role: "analyst" | "viewer"; sessionId: string };
export type SignIn = { state: string; nonce: string; verifier: string };

function parseUrl(value?: string) {
  if (!value) return null;
  try {
    const url = new URL(value);
    return url.username || url.password || url.search || url.hash ? null : url;
  } catch { return null; }
}

export function site(headers: Pick<Headers, "get">): Site | null {
  const origin = parseUrl(process.env.MOAT_PUBLIC_ORIGIN);
  if (!origin || origin.pathname !== "/" || headers.get("host") !== origin.host) return null;
  if (process.env.MOAT_LOCAL_PREVIEW === "1" && process.env.MOAT_AUTH_MODE !== "oidc") {
    return ["http:", "https:"].includes(origin.protocol) &&
      ["localhost", "127.0.0.1", "[::1]"].includes(origin.hostname) ? { mode: "local", origin } : null;
  }
  const issuer = parseUrl(process.env.MOAT_OIDC_ISSUER);
  const clientId = process.env.MOAT_OIDC_CLIENT_ID;
  const secret = process.env.MOAT_SESSION_SECRET;
  if (process.env.MOAT_AUTH_MODE !== "oidc" || origin.protocol !== "https:" ||
      issuer?.protocol !== "https:" || !clientId || !secret || !/^[A-Za-z0-9_-]{43}$/.test(secret)) return null;
  const key = Buffer.from(secret, "base64url");
  if (key.length !== 32 || key.toString("base64url") !== secret) return null;
  return { mode: "oidc", origin, issuer, clientId, clientSecret: process.env.MOAT_OIDC_CLIENT_SECRET, key };
}

function configuredSubjects(name: string) {
  return (process.env[name] ?? "").split(",").map(value => value.trim()).filter(Boolean);
}

export function roleFor(subject: string): User["role"] | null {
  if (subject === "local-analyst" || subject.length === 0 || subject.length > 180) return null;
  if (configuredSubjects("MOAT_ANALYST_SUBJECTS").includes(subject)) return "analyst";
  return configuredSubjects("MOAT_VIEWER_SUBJECTS").includes(subject) ? "viewer" : null;
}

export function sameOrigin(headers: Headers, origin: URL) {
  return headers.get("origin") === origin.origin;
}

async function seal(site: HostedSite, audience: string, payload: Record<string, string>, expires: number) {
  return new EncryptJWT({ ...payload, identityProvider: site.issuer.href, clientId: site.clientId })
    .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
    .setIssuer(site.origin.origin).setAudience(audience).setIssuedAt().setExpirationTime(expires)
    .encrypt(site.key);
}

async function unseal(site: HostedSite, audience: string, value?: string) {
  if (!value || value.length > 2048) return null;
  try {
    const { payload } = await jwtDecrypt(value, site.key, {
      issuer: site.origin.origin, audience, keyManagementAlgorithms: ["dir"], contentEncryptionAlgorithms: ["A256GCM"],
      requiredClaims: ["iat", "exp"],
    });
    return payload.identityProvider === site.issuer.href && payload.clientId === site.clientId ? payload : null;
  } catch { return null; }
}

export function sealLogin(site: HostedSite, login: SignIn) {
  return seal(site, "moat-login", login, Math.floor(Date.now() / 1000) + 300);
}

export async function readLogin(site: HostedSite, value?: string): Promise<SignIn | null> {
  const data = await unseal(site, "moat-login", value);
  return data && typeof data.state === "string" && typeof data.nonce === "string" && typeof data.verifier === "string"
    ? { state: data.state, nonce: data.nonce, verifier: data.verifier } : null;
}

export async function issueSession(site: HostedSite, subject: string, idTokenExpires: number) {
  const now = Math.floor(Date.now() / 1000);
  const expires = Math.min(idTokenExpires, now + 7200);
  if (!Number.isFinite(expires) || expires <= now || !roleFor(subject)) return null;
  return {
    value: await seal(site, "moat-session", { sub: subject, sid: randomUUID() }, expires),
    maxAge: expires - now,
  };
}

export async function currentUser(site: Site, cookies: CookieSource): Promise<User | null> {
  if (site.mode === "local") {
    const session = cookies.get(previewCookie)?.value;
    return { subject: "local-analyst", role: "analyst", sessionId: session && uuid.test(session) ? session : randomUUID() };
  }
  const claims = await unseal(site, "moat-session", cookies.get(sessionCookie)?.value);
  if (typeof claims?.sub !== "string" || typeof claims.sid !== "string" || !uuid.test(claims.sid)) return null;
  const role = roleFor(claims.sub);
  return role ? { subject: claims.sub, role, sessionId: claims.sid } : null;
}
