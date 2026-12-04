#!/usr/bin/env python3
"""Measure persistent worker readiness and idle RSS on Linux (non-race builds).

Usage: benchmark_workers.py fingerprint-binary web-binary prepared-v2.json cff.json
Run against binaries built from the base revision and the changed revision.
"""
import http.server
import json
import os
import statistics
import subprocess
import sys
import threading
import time


class Target(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = b"<html><title>benchmark</title>unrecognized-page</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Set-Cookie", "sid=abc; Path=/")
        self.send_header("Cache-Control", "private, no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def measure(command, request):
    env = dict(os.environ)
    env.pop("GOMEMLIMIT", None)
    start = time.monotonic()
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env=env) as process:
        process.stdin.write(json.dumps(request).encode() + b"\n")
        process.stdin.flush()
        response = process.stdout.readline()
        latency = time.monotonic() - start
        if not response:
            raise RuntimeError(f"worker exited: {process.poll()}")
        result = json.loads(response)
        if command[0] == sys.argv[2] and result.get("error"):
            raise RuntimeError(result["error"])
        if command[0] == sys.argv[2] and result.get("execution_profile") != "web-full-v2":
            raise RuntimeError("web measurement did not execute the full profile")
        time.sleep(2)
        with open(f"/proc/{process.pid}/status") as status:
            rss = next(int(line.split()[1]) / 1024 for line in status if line.startswith("VmRSS:"))
        process.stdin.close()
        process.wait(timeout=10)
    return latency, rss


if __name__ == "__main__":
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Target)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with open(sys.argv[4]) as source:
        cff = json.load(source)
    request = {"id": "perf", "protocol": "shen-web-v1", "url": f"http://127.0.0.1:{server.server_port}/",
               "connect_ip": "127.0.0.1", "timeout_ms": 2000, "cff": cff,
               "execution_profile": "web-full-v2", "max_requests": 8,
               "web_scan_options": {"passive": True, "active": False, "js_dom": False, "screenshot": False}}
    rows = {"web_profile": "web-full-v2", "cff_apps": len(cff["apps"])}
    for name, command, payload in [
        ("fingerprint", [sys.argv[1], "--bundle-file", sys.argv[3]], {}),
        ("web", [sys.argv[2]], request),
    ]:
        samples = [measure(command, payload) for _ in range(3)]
        rows[name] = {"samples": samples, "median_seconds": statistics.median(s[0] for s in samples),
                      "median_rss_mib": statistics.median(s[1] for s in samples)}
    server.shutdown()
    print(json.dumps(rows, indent=2))
