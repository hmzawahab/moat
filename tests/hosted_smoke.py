"""Exercise the production dashboard, private API, and a local TLS OpenID provider."""

import base64
import hashlib
import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from secrets import token_hex
from threading import Thread
from time import monotonic, sleep, time
from urllib.parse import parse_qs, unquote_plus, urlencode, urlsplit
from uuid import uuid4

import jwt
import requests
from cryptography.hazmat.primitives.asymmetric import rsa

from pipeline.demo import build_demo_bundle


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


@contextmanager
def https_server(handler, certificate, key):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_context.load_cert_chain(certificate, key)
        server.socket = ssl_context.wrap_socket(server.socket, server_side=True)
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"https://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            worker.join(timeout=5)


class QuietHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def reply(self, status, payload):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(payload).encode())


class IdentityProvider(QuietHandler):
    account = "analyst-fixture"
    codes = {}
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    @property
    def issuer(self):
        return f"https://127.0.0.1:{self.server.server_port}"

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/.well-known/openid-configuration":
            return self.reply(200, {
                "issuer": self.issuer, "authorization_endpoint": f"{self.issuer}/authorize",
                "token_endpoint": f"{self.issuer}/token", "jwks_uri": f"{self.issuer}/jwks",
                "response_types_supported": ["code"], "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"], "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["client_secret_basic"],
            })
        if url.path == "/jwks":
            key = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.private_key.public_key()))
            return self.reply(200, {"keys": [{**key, "kid": "test", "alg": "RS256", "use": "sig"}]})
        if url.path == "/authorize":
            query = {name: values[0] for name, values in parse_qs(url.query).items()}
            assert query["scope"] == "openid" and query["code_challenge_method"] == "S256"
            assert query["client_id"] == "moat-test" and query["response_type"] == "code"
            code = token_hex(16)
            self.codes[code] = {**query, "sub": self.account}
            self.send_response(302)
            self.send_header("Location", query["redirect_uri"] + "?" + urlencode({"code": code, "state": query["state"]}))
            self.end_headers()
            return
        self.reply(404, {})

    def do_POST(self):
        if self.path != "/token":
            return self.reply(404, {})
        body = {name: values[0] for name, values in parse_qs(
            self.rfile.read(int(self.headers["Content-Length"])).decode()).items()}
        authorization = self.headers.get("Authorization", "")
        decoded = unquote_plus(base64.b64decode(authorization.removeprefix("Basic ")).decode())
        code = self.codes.pop(body.get("code"), None)
        if code is None or not authorization.startswith("Basic ") or decoded != "moat-test:fixture-identity-secret":
            return self.reply(401, {"error": "invalid_client"})
        challenge = base64.urlsafe_b64encode(hashlib.sha256(body["code_verifier"].encode()).digest()).rstrip(b"=").decode()
        if challenge != code["code_challenge"] or body["redirect_uri"] != code["redirect_uri"]:
            return self.reply(400, {"error": "invalid_grant"})
        now = int(time())
        token = jwt.encode({
            "iss": self.issuer, "sub": code["sub"], "aud": "moat-test", "exp": now + 1200,
            "iat": now, "nonce": code["nonce"],
        }, self.private_key, algorithm="RS256", headers={"kid": "test"})
        self.reply(200, {"id_token": token, "access_token": "fixture-access", "token_type": "Bearer"})


class DashboardProxy(QuietHandler):
    port = 0

    def forward(self):
        with_body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=65)
        try:
            connection.request(self.command, self.path, with_body or None, {
                key: value for key, value in self.headers.items() if key.lower() not in {"connection", "accept-encoding"}
            })
            response = connection.getresponse()
            body = response.read()
            self.send_response(response.status)
            # This HTTP/1.0 proxy closes after each response. Forwarding Node's
            # Keep-Alive would let the TLS client reuse a socket as it closes.
            for key, value in response.getheaders():
                if key.lower() not in {"transfer-encoding", "content-length", "connection", "keep-alive"}:
                    self.send_header(key, value)
            self.send_header("Connection", "close")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except ConnectionRefusedError:
            self.reply(503, {"detail": "Dashboard is starting"})
        finally:
            connection.close()

    do_GET = do_POST = do_PUT = forward


def wait_for(callback, condition, timeout=30):
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        try:
            response = callback()
            if condition(response):
                return response
        except requests.ConnectionError:
            pass
        sleep(0.15)
    raise AssertionError("Expected demo state did not appear")


def smoke(public, certificate, issuer, review_flow_id):
    def client(account):
        session = requests.Session()
        session.verify = str(certificate)
        issuer.account = account
        initial = session.get(public + "/api/auth/login", allow_redirects=False, timeout=10)
        assert initial.status_code == 307 and "__Host-moat-login=" in initial.headers["Set-Cookie"]
        return session, initial.headers["Location"]

    def login(account, expected_path="/"):
        session, sign_in_url = client(account)
        result = session.get(sign_in_url, timeout=12)
        assert result.url == public + expected_path, (account, result.url, [cookie.name for cookie in session.cookies])
        return session, result.text

    guest = requests.Session()
    guest.verify = str(certificate)
    landing = guest.get(public, timeout=10)
    assert "Sign in to the analyst workspace" in landing.text
    assert landing.headers.get("Connection") == "close" and "Keep-Alive" not in landing.headers
    assert guest.get(public + "/api/moat/model/status", timeout=5).status_code == 401

    unauthorized, _ = login("unlisted-fixture", "/?login=denied")
    assert unauthorized.get(public + "/api/moat/model/status", timeout=5).status_code == 401
    challenged, url = client("analyst-fixture")
    redirect = challenged.get(url, allow_redirects=False, timeout=10).headers["Location"]
    wrong_state = redirect.split("&state=", 1)[0] + "&state=wrong"
    assert challenged.get(wrong_state, timeout=5).url == public + "/?login=failed"

    viewer, viewer_html = login("viewer-fixture")
    assert "Alert queue" in viewer_html and "Start replay" not in viewer_html
    assert viewer.get(public + "/api/moat/model/status", timeout=5).ok
    for path, method in (("replays", "POST"), ("proposals", "POST"), ("investigate", "POST"), ("audit", "GET")):
        response = viewer.request(method, public + "/api/moat/" + path,
                                  headers={"Origin": public}, json={} if method == "POST" else None, timeout=5)
        assert response.status_code == 403, path

    owner, _ = login("analyst-fixture")
    auth_cookie = next(cookie for cookie in owner.cookies if cookie.name == "__Host-moat-session")
    assert auth_cookie.secure and "HttpOnly" in auth_cookie._rest and auth_cookie.path == "/"
    assert owner.post(public + "/api/moat/replays", json={}, headers={"Origin": "https://example.invalid"}, timeout=5).status_code == 403
    started = owner.post(public + "/api/moat/replays", headers={"Origin": public},
                         json={"request_id": str(uuid4())}, timeout=5)
    assert started.ok, started.text
    run_id = started.json()["run_id"]
    state = wait_for(lambda: owner.get(public + "/api/moat/replays/current", timeout=5),
                     lambda result: result.ok and result.json()["status"] == "completed")
    current = state.json()
    alerts = owner.get(public + "/api/moat/alerts", params={"run_id": run_id}, timeout=5).json()["items"]
    low = owner.get(public + "/api/moat/alerts", params={"run_id": run_id, "severity": "low", "limit": 50}, timeout=5).json()["items"]
    reviewed = next(row for row in low if row["flow_id"] == review_flow_id)
    alert = next(row for row in alerts if row["host_id"] != reviewed["host_id"])

    def submit(method, path, payload):
        return owner.request(method, public + "/api/moat/" + path, headers={"Origin": public}, json=payload, timeout=50)

    preview = submit("POST", "proposals", {"kind": "block_host", "run_id": run_id, "alert_id": alert["alert_id"]})
    assert preview.ok, preview.text
    plan = preview.json()
    decided = submit("PUT", f"proposals/{plan['proposal_id']}/decision", {"choice": "approve", "preview": plan["preview"]})
    assert decided.ok and decided.json()["decided_by"] == "analyst-fixture", decided.text
    result = submit("POST", "investigate", {"run_id": run_id, "alert_id": alert["alert_id"], "through": current["observed_at"]})
    assert result.ok and result.json()["evidence_ids"], result.text
    history = {"run_id": run_id, "alert_id": alert["alert_id"]}
    assert len(owner.get(public + "/api/moat/investigations", params=history, timeout=5).json()) == 1
    other, _ = login("analyst-fixture")
    assert other.get(public + "/api/moat/investigations", params=history, timeout=5).json() == []

    verdict = submit("PUT", f"alerts/{reviewed['alert_id']}/verdict", {
        "verdict_id": str(uuid4()), "verdict": "false_alarm", "model_version": reviewed["model_version"],
    })
    assert verdict.ok and verdict.json()["eligible"]

    def pending(kind):
        response = wait_for(lambda: owner.get(public + "/api/moat/proposals", timeout=5),
                            lambda result: result.ok and any(
                                row["kind"] == kind and row["decision"] is None for row in result.json()))
        return next(row for row in response.json() if row["kind"] == kind and row["decision"] is None)

    def approve(plan):
        response = submit("PUT", f"proposals/{plan['proposal_id']}/decision",
                          {"choice": "approve", "preview": plan["preview"]})
        assert response.ok, response.text

    approve(pending("train"))
    candidate = pending("promote")
    approve(candidate)
    active = owner.get(public + "/api/moat/model/status", timeout=5).json()["model_version"]
    assert active == candidate["args"]["candidate_version"]
    assert owner.post(public + "/api/auth/logout", headers={"Origin": public}, timeout=5).ok
    assert owner.get(public + "/api/moat/model/status", timeout=5).status_code == 401
    print("PASS hosted TLS sign-in, state rejection, allowlists, viewer restrictions, real analyst audit actor, case isolation, and sign-out")
    print("PASS hosted synthetic verdict, candidate evaluation, and separate promotion")
    return active, run_id


@contextmanager
def process(command, env):
    with subprocess.Popen(command, env=env) as child:
        try:
            yield
        finally:
            child.terminate()
            child.wait(timeout=15)


def main():
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        output = Path(directory)
        certificate, key = output / "certificate.pem", output / "key.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes",
            "-keyout", str(key), "-out", str(certificate), "-days", "1",
            "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        issuer = stack.enter_context(https_server(IdentityProvider, certificate, key))
        DashboardProxy.port = free_port()
        public = stack.enter_context(https_server(DashboardProxy, certificate, key))
        api_port = free_port()
        internal = f"http://127.0.0.1:{api_port}"
        bundle = output / "bundle"
        review_flow_id = build_demo_bundle(bundle)
        env = {key: value for key, value in os.environ.items() if key not in {"NVIDIA_API_KEY", "ANTHROPIC_API_KEY"}}
        env.update({
            "MOAT_AUTH_MODE": "oidc", "MOAT_LOCAL_PREVIEW": "0", "MOAT_PUBLIC_ORIGIN": public,
            "MOAT_OIDC_ISSUER": issuer, "MOAT_OIDC_CLIENT_ID": "moat-test", "MOAT_OIDC_CLIENT_SECRET": "fixture-identity-secret",
            "MOAT_SESSION_SECRET": base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode(),
            "MOAT_ANALYST_SUBJECTS": "analyst-fixture", "MOAT_VIEWER_SUBJECTS": "viewer-fixture",
            "MOAT_INTERNAL_API": internal, "MOAT_INTERNAL_INVESTIGATION": internal, "MOAT_BUNDLE_DIR": str(bundle),
            "MOAT_REPLAY_INTERVAL": ".15", "MOAT_ADAPT_INTERVAL": ".25",
            "NODE_EXTRA_CA_CERTS": str(certificate), "NODE_ENV": "production",
            **{f"MOAT_{name}_TOKEN": token_hex(32) for name in ("READ", "REPLAY", "INVESTIGATION", "ANALYST")},
        })
        backend = [sys.executable, "-m", "uvicorn", "api.hosted:app", "--host", "127.0.0.1",
                   "--port", str(api_port), "--no-access-log"]
        with process(backend, env):
            wait_for(lambda: requests.get(internal + "/readyz", timeout=3), lambda result: result.ok)
            stack.enter_context(process(["node", "web/.next/standalone/server.js"],
                                        {**env, "HOSTNAME": "127.0.0.1", "PORT": str(DashboardProxy.port)}))
            wait_for(lambda: requests.get(public + "/api/moat/model/status", verify=str(certificate), timeout=3),
                     lambda result: result.status_code == 401)
            active, run_id = smoke(public, certificate, IdentityProvider, review_flow_id)
        with process(backend, env):
            wait_for(lambda: requests.get(internal + "/readyz", timeout=3), lambda result: result.ok)
            read_headers = {"X-Moat-Read-Token": env["MOAT_READ_TOKEN"]}
            assert requests.get(internal + "/v1/model/status", headers=read_headers, timeout=5).json()["model_version"] == active
            assert requests.get(internal + "/v1/replays/current", headers=read_headers, timeout=5).json()["run_id"] == run_id
            print("PASS replay and promoted model persist after backend restart")


if __name__ == "__main__":
    main()
