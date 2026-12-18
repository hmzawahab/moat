import { cookies, headers } from "next/headers";
import { Shield } from "lucide-react";
import { MoatWorkspace } from "@/components/moat-workspace";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { currentUser, site } from "@/lib/server/access";

const signInMessages: Record<string, string> = {
  denied: "This account does not have access to the Moat workspace.",
  failed: "Sign-in could not be confirmed. Start a new sign-in to try again.",
  unavailable: "The sign-in provider is temporarily unavailable.",
};

export default async function Home({ searchParams }: { searchParams: Promise<{ login?: string }> }) {
  const access = site(await headers());
  const cookieStore = await cookies();
  const user = access && await currentUser(access, cookieStore);
  if (user) return <MoatWorkspace role={user.role} hosted={access.mode === "oidc"}
    liveEnabled={access.mode === "local" && Boolean(process.env.MOAT_LIVE_CIDR)}
    sidebarOpen={cookieStore.get("sidebar_state")?.value !== "false"} />;
  const { login } = await searchParams;
  const notice = login && Object.hasOwn(signInMessages, login) ? signInMessages[login] : undefined;
  return <main className="grid min-h-dvh place-items-center bg-muted/45 p-6">
    <Card className="w-full max-w-sm">
      <CardHeader>
        <span className="mb-2 grid size-10 place-items-center rounded-lg bg-primary text-primary-foreground"><Shield className="size-5" aria-hidden="true" /></span>
        <CardTitle className="text-xl">Moat</CardTitle>
        <CardDescription>{access ? "Sign in to the analyst workspace." : "This workspace is unavailable."}</CardDescription>
      </CardHeader>
      {access && <CardContent className="space-y-3">
        {notice && <p role="status" className="text-sm text-muted-foreground">{notice}</p>}
        <Button asChild className="w-full"><a href="/api/auth/login">Sign in</a></Button>
      </CardContent>}
    </Card>
  </main>;
}
