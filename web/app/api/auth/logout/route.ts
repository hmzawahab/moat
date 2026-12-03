import { NextRequest, NextResponse } from "next/server";
import { loginCookie, sameOrigin, secureCookie, sessionCookie, site } from "@/lib/server/access";

export async function POST(request: NextRequest) {
  const access = site(request.headers);
  if (access?.mode !== "oidc" || !sameOrigin(request.headers, access.origin)) {
    return NextResponse.json({ detail: "Use the dashboard to sign out." }, { status: 403 });
  }
  const response = NextResponse.redirect(new URL("/", access.origin), { status: 303, headers: { "Cache-Control": "no-store" } });
  for (const name of [sessionCookie, loginCookie]) response.cookies.set(name, "", { ...secureCookie, maxAge: 0 });
  return response;
}
