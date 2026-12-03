import { NextRequest, NextResponse } from "next/server";
import { issueSession, loginCookie, readLogin, secureCookie, sessionCookie, site } from "@/lib/server/access";
import { finishSignIn } from "@/lib/server/oidc";

export async function GET(request: NextRequest) {
  const access = site(request.headers);
  if (access?.mode !== "oidc") return NextResponse.json({ detail: "Hosted sign-in is unavailable." }, { status: 404 });
  const redirect = (path: string) => {
    const response = NextResponse.redirect(new URL(path, access.origin), {
      headers: { "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" },
    });
    response.cookies.set(loginCookie, "", { ...secureCookie, maxAge: 0 });
    return response;
  };
  const login = await readLogin(access, request.cookies.get(loginCookie)?.value);
  if (!login) return redirect("/?login=failed");
  try {
    const claims = await finishSignIn(access, request.nextUrl.search, login);
    if (!claims) return redirect("/?login=failed");
    const session = await issueSession(access, claims.sub, claims.exp);
    if (!session) return redirect("/?login=denied");
    const response = redirect("/");
    response.cookies.set(sessionCookie, session.value, { ...secureCookie, maxAge: session.maxAge });
    return response;
  } catch (error) {
    const code = error && typeof error === "object" && "code" in error ? String(error.code) : "";
    console.warn("OIDC callback rejected", /^[A-Z_]{1,64}$/.test(code) ? code : "INVALID_RESPONSE");
    return redirect("/?login=failed");
  }
}
