import { NextRequest, NextResponse } from "next/server";
import { loginCookie, sealLogin, secureCookie, site } from "@/lib/server/access";
import { beginSignIn } from "@/lib/server/oidc";

export async function GET(request: NextRequest) {
  const access = site(request.headers);
  if (access?.mode !== "oidc") return NextResponse.json({ detail: "Hosted sign-in is unavailable." }, { status: 404 });
  try {
    const { login, url } = await beginSignIn(access);
    const response = NextResponse.redirect(url, { headers: { "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" } });
    response.cookies.set(loginCookie, await sealLogin(access, login), { ...secureCookie, maxAge: 300 });
    return response;
  } catch {
    return NextResponse.redirect(new URL("/?login=unavailable", access.origin), { headers: { "Cache-Control": "no-store" } });
  }
}
