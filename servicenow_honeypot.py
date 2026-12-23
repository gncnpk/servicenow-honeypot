#!/usr/bin/env python3
"""Low-interaction ServiceNow AI Platform honeypot.

CVE-2026-138442 sensor. No ServiceNow code, no script execution,
no reflection, no outbound requests. Synthetic replies only.
"""
import argparse, json, re, sys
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

LOGIN = b"""<!doctype html><html><head><title>Login</title></head><body>
<h1>Sign in</h1><form method="post" action="/login.do">
<label>User name <input name="user_name"></label>
<label>Password <input type="password" name="user_password"></label>
<button type="submit">Log in</button></form></body></html>"""

class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""
    log_path = None
    def log_message(self, *args): pass
    def _send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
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
        if path in ("/", "/login.do", "/navpage.do", "/sp", "/ess"):
            status = self._send(200, LOGIN, extra={"Set-Cookie": "JSESSIONID=honeypot; Path=/; HttpOnly"})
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
            with open(self.log_path, "a", encoding="utf-8") as f: f.write(line + "\n")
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
