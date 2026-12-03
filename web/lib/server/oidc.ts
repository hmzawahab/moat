import "server-only";

import * as oidc from "openid-client";
import type { HostedSite, SignIn } from "./access";

let cached: { issuer: string; clientId: string; clientSecret?: string; config: Promise<oidc.Configuration> } | undefined;
function configuration(site: HostedSite) {
  const issuer = site.issuer.href;
  if (cached?.issuer === issuer && cached.clientId === site.clientId && cached.clientSecret === site.clientSecret) {
    return cached.config;
  }
  const config = oidc.discovery(site.issuer, site.clientId, site.clientSecret,
    site.clientSecret ? oidc.ClientSecretBasic(site.clientSecret) : oidc.None(), {
      timeout: 8, execute: [oidc.enableNonRepudiationChecks],
    }).catch(error => {
      if (cached?.config === config) cached = undefined;
      throw error;
    });
  cached = { issuer, clientId: site.clientId, clientSecret: site.clientSecret, config };
  return config;
}

function callback(site: HostedSite) {
  return new URL("/api/auth/callback", site.origin);
}

export async function beginSignIn(site: HostedSite) {
  const config = await configuration(site);
  const login: SignIn = { verifier: oidc.randomPKCECodeVerifier(), state: oidc.randomState(), nonce: oidc.randomNonce() };
  const url = oidc.buildAuthorizationUrl(config, {
    redirect_uri: callback(site).href, scope: "openid", state: login.state, nonce: login.nonce,
    code_challenge: await oidc.calculatePKCECodeChallenge(login.verifier), code_challenge_method: "S256",
  });
  return { login, url };
}

export async function finishSignIn(site: HostedSite, search: string, login: SignIn) {
  const url = callback(site);
  url.search = search;
  const tokens = await oidc.authorizationCodeGrant(await configuration(site), url, {
    pkceCodeVerifier: login.verifier, expectedState: login.state, expectedNonce: login.nonce, idTokenExpected: true,
  });
  return tokens.claims();
}
