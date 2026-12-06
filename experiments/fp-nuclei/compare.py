"""Controlled local experiment; never scans an external target.

Run with NUCLEI_BINARY and POC_WORKER_BINARY set. All files and runtime homes
live under the supplied output directory; the parent reaps each process group.
"""
import argparse
import http.client
import json
import os
from pathlib import Path
import signal
import shutil
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

parser = argparse.ArgumentParser()
parser.add_argument("--out", type=Path, required=True)
parser.add_argument("--templates", type=int, default=32)
parser.add_argument("--epochs", type=int, default=3)
args = parser.parse_args()
args.out.mkdir(parents=True, exist_ok=True)
lock = threading.Lock()
state = {"requests": 0, "next": 0.0}


class Fixture(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *unused):
        pass

    def do_GET(self):
        body = b"fixture product 1.0 vulnerable-proof" if self.path.startswith("/vulnerable/") else b"fixture product 2.0 safe-release"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class ScopeProxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *unused):
        pass

    def do_GET(self):
        target = urlsplit(self.path)
        if target.hostname != "127.0.0.1" or target.port != fixture.server_port or target.path not in ("/vulnerable/health", "/safe/health"):
            self.send_error(502)
            return
        with lock:
            wait = max(0, state["next"] - time.monotonic())
            if wait:
                time.sleep(wait)
            state["next"] = time.monotonic() + 0.1
            state["requests"] += 1
        conn = http.client.HTTPConnection("127.0.0.1", fixture.server_port, timeout=8)
        try:
            conn.request("GET", target.path, headers={"User-Agent": self.headers.get("User-Agent", "fixture")})
            response = conn.getresponse()
            body = response.read()
            self.send_response(response.status)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(body)
        finally:
            conn.close()


fixture = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
proxy = ThreadingHTTPServer(("127.0.0.1", 0), ScopeProxy)
for server in (fixture, proxy):
    threading.Thread(target=server.serve_forever, daemon=True).start()
templates = args.out / "templates"
templates.mkdir(exist_ok=True)
files = []
for i in range(args.templates):
    path = templates / f"fixture-{i:03d}.yaml"
    path.write_text(f'''id: fixture-proof-{i}
info:
  name: Fixture proof {i}
  author: shen
  severity: high
  metadata:
    product: fixture-product
    max-request: 1
http:
  - method: GET
    path: ["{{{{BaseURL}}}}/health"]
    matchers:
      - type: word
        part: body
        words: ["vulnerable-proof"]
''')
    files.append(str(path.resolve()))
targets = [f"http://127.0.0.1:{fixture.server_port}/{release}" for release in ("vulnerable", "safe")]
proxy_url = f"http://127.0.0.1:{proxy.server_port}"


def environment(name):
    home = args.out / name
    home.mkdir(exist_ok=True)
    for sub in ("config", "cache", "tmp"):
        (home / sub).mkdir(exist_ok=True)
    return {"PATH": os.environ["PATH"], "HOME": str(home.resolve()), "XDG_CONFIG_HOME": str((home / "config").resolve()), "XDG_CACHE_HOME": str((home / "cache").resolve()), "TMPDIR": str((home / "tmp").resolve()), "GOMAXPROCS": "2", "GOMEMLIMIT": "256MiB", "NO_COLOR": "1", "DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD": "true"}


def cli_command(selected, clustered):
    command = [os.environ["NUCLEI_BINARY"], "-target", ",".join(targets), "-templates", ",".join(selected), "-type", "http", "-jsonl", "-silent", "-no-color", "-matcher-status", "-include-rr", "-disable-update-check", "-no-interactsh", "-disable-redirects", "-no-httpx", "-no-stdin", "-proxy", proxy_url, "-proxy-internal", "-auth=false", "-rate-limit", "1000", "-bulk-size", "1", "-concurrency", "1", "-payload-concurrency", "1", "-retries", "0", "-timeout", "8", "-response-size-read", "1048576", "-response-size-save", "196608", "-scan-strategy", "host-spray"]
    if not clustered:
        command.append("-disable-clustering")
    return command


def measured_cli(name, groups, epochs):
    env = environment(name)
    before = state["requests"]
    times = []
    events = matches = peak = 0
    for epoch in range(epochs):
        started = time.monotonic()
        for group_index, group in enumerate(groups):
            rss = args.out / f"{name}-rss.txt"
            command = [os.environ.get("TIME_BINARY") or shutil.which("time"), "-f", "%M", "-o", str(rss)] + cli_command(group, name != "baseline")
            with (args.out / f"{name}.stderr").open("ab") as errors:
                child = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=errors, env=env, start_new_session=True)
                try:
                    output, _ = child.communicate(timeout=120)
                finally:
                    if child.poll() is None:
                        os.killpg(child.pid, signal.SIGKILL)
                        child.wait()
            if child.returncode:
                raise RuntimeError(f"{name} exited {child.returncode}")
            peak = max(peak, int(rss.read_text().strip()))
            for line in output.splitlines():
                event = json.loads(line)
                events += 1
                matches += bool(event.get("matcher-status"))
        times.append((time.monotonic() - started) * 1000)
    return {"epoch_ms": times, "total_ms": sum(times), "peak_rss_kib": peak, "requests": state["requests"] - before, "events": events, "matches": matches}


results = {"templates": args.templates, "targets": len(targets), "epochs": args.epochs, "rate_per_ip": 10}
results["baseline"] = measured_cli("baseline", [files[i:i+4] for i in range(0, len(files), 4)], 1)
results["1B"] = measured_cli("1B", [files], args.epochs)
before = state["requests"]
rss = args.out / "1A-rss.txt"
with (args.out / "1A.stderr").open("wb") as errors:
    child = subprocess.Popen([os.environ.get("TIME_BINARY") or shutil.which("time"), "-f", "%M", "-o", str(rss), os.environ["POC_WORKER_BINARY"]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, text=True, env=environment("1A"), start_new_session=True)
    epochs = []
    try:
        for epoch in range(args.epochs):
            started = time.monotonic()
            child.stdin.write(json.dumps({"Templates": files, "Targets": targets, "Proxy": proxy_url}) + "\n")
            child.stdin.flush()
            while True:
                line = child.stdout.readline()
                if not line:
                    raise RuntimeError("SDK worker omitted a result")
                if line.startswith("{\"events\""):
                    result = json.loads(line)
                    break
            result["wall_ms"] = (time.monotonic() - started) * 1000
            epochs.append(result)
        child.stdin.close()
        child.wait(timeout=20)
    finally:
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait()
results["1A"] = {"epochs": epochs, "total_ms": sum(epoch["wall_ms"] for epoch in epochs), "peak_rss_kib": int(rss.read_text().strip()), "requests": state["requests"] - before}
(args.out / "results.json").write_text(json.dumps(results, indent=2) + "\n")
print(json.dumps(results, indent=2))
for server in (proxy, fixture):
    server.shutdown()
    server.server_close()
