#!/usr/bin/env python3
"""Low-interaction ServiceNow AI Platform honeypot.

CVE-2026-138442 sensor. No ServiceNow code, no script execution,
no reflection, no outbound requests. Synthetic replies only.
"""
import argparse, json, re, secrets, sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus, urlparse

VERSION = "1.0.0"
BUILD = "zurich-12-01-2026_11_01"
MAX_BODY = 262144

REFLECTION = re.compile(r"(java\.|javax\.|com\.glide|com\.snc|glidescript|scriptinclude|sys_script|classloader|forname|getclass|reflection|runtime|processbuilder|groovy|javascript:|eval\(|function\s*\(|gs\.|gliderecord|sysparm_processor|sysparm_scope|processor=|class=|classname|script=)", re.I)
AI_PATH = re.compile(r"(\bai\b|agent|now-assist|nowassist|virtual-agent|llm|genai|\bml\b|predict)", re.I)
SN_PATH = re.compile(r"^/(login\.do|navpage\.do|nav_to\.do|xmlhttp\.do|stats\.do|sp|ess|api/now/|oauth_token\.do|sys_.*\.do|.*_list\.do|consumer\.do|self_registration\.do)", re.I)

def classify(path, body, headers):
    text = unquote_plus(path + " " + body[:8192] + " " + " ".join(headers.values()))
    tags = []
    if SN_PATH.search(path): tags.append("servicenow-path")
    if AI_PATH.search(text): tags.append("ai-platform")
    if REFLECTION.search(text): tags.append("reflection-or-script")
    if re.search(r"(curl\s+https?|wget\s+https?|certutil|powershell|bash\s+-|/bin/sh|downloadstring|invoke-expression)", text, re.I): tags.append("loader")
    if re.search(r"(marker|whoami|hostname|machinename|id;|uname)", text, re.I): tags.append("marker")
    likely = "reflection-or-script" in tags and ("servicenow-path" in tags or "ai-platform" in tags)
    return tags, likely

LOGIN = b"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<link rel="icon" href="/favicon.ico"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ServiceNow</title>
<style>body{margin:0;font-family:Arial,Helvetica,sans-serif;background:radial-gradient(circle at 20% 20%,#2a3f5f 0,#101d33 45%,#08111f 100%);color:#172b4d}
main{min-height:100vh;display:grid;place-items:center;padding:24px;box-sizing:border-box}
.card{background:linear-gradient(#eef0fa 0 90px,#fff 90px);width:min(420px,100%);padding:40px;box-sizing:border-box;border:1px solid #dfe3e8;border-radius:8px;box-shadow:0 8px 30px rgba(0,0,0,.08)}
.mark{font-size:28px;color:#101d33;font-weight:700;letter-spacing:-.5px;margin-bottom:8px}.mark span{color:#62d84e}
.sub{color:#5e6c84;margin-bottom:28px}label{display:block;font-size:14px;font-weight:600;margin:18px 0 6px}
input{width:100%;padding:11px 12px;box-sizing:border-box;border:1px solid #a5adba;border-radius:4px;font-size:16px}
button{width:100%;margin-top:24px;padding:12px;border:0;border-radius:24px;background:#62d84e;color:#0b2e13;font-size:16px;font-weight:700;cursor:pointer}
.links{margin-top:20px;font-size:14px}.links a{color:#005eb8;text-decoration:none}
footer{margin-top:28px;color:#8993a4;font-size:12px}</style></head><body><main>
<form class="card" name="loginPage" id="loginPage" method="post" action="login.do"><input name="sysparm_ck" type="hidden" value="honeypot">
<div class="mark">Service<span>Now</span></div><div class="sub">Sign in to your instance</div>
<label for="u">User name</label><input id="u" name="user_name" autocomplete="username">
<label for="p">Password</label><input id="p" type="password" name="user_password" autocomplete="current-password">
<button name="not_important" id="sysverb_login" type="submit">Log in</button><input type="hidden" name="sys_action" value="sysverb_login"><input type="hidden" name="sysparm_login_url" value="welcome.do">
<div class="links"><a href="/$pwd_reset.do?sysparm_url=ss_default">Forgot Password ?</a></div>
<footer>Zurich Patch 12</footer></form></main></body></html>"""

class Handler(BaseHTTPRequestHandler):
    server_version = "ServiceNow"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    def version_string(self): return "ServiceNow"
    log_path = None
    def log_message(self, *args): pass
    def _send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Is-Logged-In", "false")
        self.send_header("X-Transaction-ID", secrets.token_hex(6))
        self.send_header("Cache-Control", "no-cache,no-store,must-revalidate,max-age=-1")
        self.send_header("Expires", "0")
        self.send_header("Pragma", "no-store,no-cache")
        self.send_header("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
        self.send_header("Server-Timing", "sem_wait;dur=0, sesh_wait;dur=0")
        for cookie in (
            f"JSESSIONID={secrets.token_hex(16).upper()}; Path=/; HttpOnly; SameSite=None; Secure",
            "glide_user=; Max-Age=0; Expires=Thu, 01-Jan-1970 00:00:10 GMT; Path=/; HttpOnly; SameSite=None; Secure",
            "glide_user_session=; Max-Age=0; Expires=Thu, 01-Jan-1970 00:00:10 GMT; Path=/; HttpOnly; SameSite=None; Secure",
            f"glide_user_route=glide.{secrets.token_hex(16)}; Max-Age=2147483647; Path=/; HttpOnly; SameSite=None; Secure",
            f"glide_session_store={secrets.token_hex(16).upper()}; Max-Age=1800; Path=/; HttpOnly; SameSite=None; Secure",
            "BIGipServerpool_honeypot=210392842.54078.0000; path=/; Httponly; Secure; SameSite=None",
        ): self.send_header("Set-Cookie", cookie)
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)
        return code
    def _handle(self):
        length = min(int(self.headers.get("Content-Length") or 0), MAX_BODY)
        raw = self.rfile.read(length) if length else b""
        body = raw.decode("utf-8", "replace")
        path = urlparse(self.path).path
        headers = {k: v for k, v in self.headers.items()}
        tags, likely = classify(self.path, body, headers)
        # Synthetic surface. Nothing supplied by the client is executed,
        # reflected into code, loaded as a class, or fetched.
        if path == "/favicon.ico":
            status = self._send(200, '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="12" fill="#101d33"/><circle cx="32" cy="32" r="18" fill="#62d84e"/></svg>', "image/svg+xml")
            fixture = "favicon"
        elif path in ("/", "/login.do", "/navpage.do", "/sp", "/ess"):
            status = self._send(200, LOGIN, extra={})
            fixture = "login"
        elif path == "/stats.do":
            status = self._send(200, f"Build name: {BUILD}\nBuild date: 11-01-2026\nInstance: honeypot\n", "text/plain")
            fixture = "stats"
        elif path.startswith("/api/now/"):
            status = self._send(401, json.dumps({"error": {"message": "User Not Authenticated", "detail": "Required to provide Auth information"}, "status": "failure"}), "application/json")
            fixture = "api-auth"
        elif path == "/xmlhttp.do":
            status = self._send(200, '<?xml version="1.0"?><xml><result/></xml>', "text/xml")
            fixture = "xmlhttp"
        elif likely:
            status = self._send(200, json.dumps({"result": {"status": "ok"}}), "application/json")
            fixture = "synthetic-ok"
        else:
            status = self._send(404, "<html><body><h1>Page not found</h1></body></html>")
            fixture = "not-found"
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "src": self.client_address[0],
            "method": self.command,
            "path": self.path[:4096],
            "headers": {k: ("[redacted]" if re.search(r"authorization|cookie|token|password|secret", k, re.I) else v[:1024]) for k, v in headers.items()},
            "body_len": len(raw),
            "body_preview": body[:4096],
            "tags": tags,
            "cve_2026_138442_likely": likely,
            "response_status": status,
            "response_fixture": fixture,
        }
        line = json.dumps(record, ensure_ascii=False)
        print(line, flush=True)
        if self.log_path:
            try:
                with open(self.log_path, "a", encoding="utf-8") as f: f.write(line + "\n")
            except OSError as e:
                print(f"log write failed: {e}", file=sys.stderr, flush=True)
    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle

def main():
    p = argparse.ArgumentParser(description="ServiceNow CVE-2026-138442 low-interaction honeypot")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8082)
    p.add_argument("--log", help="append JSON lines to this file")
    p.add_argument("--version", action="version", version=VERSION)
    a = p.parse_args()
    Handler.log_path = a.log
    print(f"servicenow-honeypot {VERSION} listening on {a.host}:{a.port}", file=sys.stderr)
    ThreadingHTTPServer((a.host, a.port), Handler).serve_forever()

if __name__ == "__main__":
    main()
