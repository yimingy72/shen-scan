#!/usr/bin/env python3
"""Real Nmap, loopback only; no privileged install or external targets.

Use the installed service-probes data via NMAPDIR if extracting a package.
The silent fixture accepts TCP and never responds; SSH immediately sends a banner.
Output distinguishes connection attempts, peak live connections and endpoint XML.
"""
import argparse
import asyncio
import json
import os
from pathlib import Path
import signal
import time
import xml.etree.ElementTree as ET


async def run_case(binary, name, kinds, timeout):
    counts = {"connections": 0, "live": 0, "peak": 0}
    writers = set()

    async def serve(reader, writer, kind):
        counts["connections"] += 1
        counts["live"] += 1
        counts["peak"] = max(counts["peak"], counts["live"])
        writers.add(writer)
        try:
            if kind == "ssh":
                writer.write(b"SSH-2.0-OpenSSH_9.6\r\n")
                await writer.drain()
            while await reader.read(65536):
                pass
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            writers.discard(writer)
            counts["live"] -= 1
            writer.close()

    servers = []
    ports = []
    for kind in kinds:
        server = await asyncio.start_server(
            lambda r, w, k=kind: serve(r, w, k), "127.0.0.1", 0
        )
        servers.append(server)
        ports.append(server.sockets[0].getsockname()[1])
    command = [binary, "-sT", "-sV", "--version-light", "-Pn", "-n",
               "--max-retries", "1", "--max-parallelism", "4",
               "--host-timeout", f"{timeout}s", "-p", ",".join(map(str, ports)),
               "-oX", "-", "127.0.0.1"]
    started = time.monotonic()
    child = await asyncio.create_subprocess_exec(
        *command, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        start_new_session=True)
    try:
        stdout, stderr = await asyncio.wait_for(child.communicate(), timeout + 5)
    except TimeoutError:
        os.killpg(child.pid, signal.SIGKILL)
        await child.wait()
        raise
    finally:
        for server in servers:
            server.close()
            await server.wait_closed()
        for writer in list(writers):
            writer.close()
    elapsed = time.monotonic() - started
    root = ET.fromstring(stdout)
    records = [{"port": int(p.attrib["portid"]),
                "state": p.find("state").attrib["state"],
                "service": p.find("service").attrib if p.find("service") is not None else {}}
               for p in root.findall(".//host/ports/port")]
    assert child.returncode == 0, stderr.decode()
    assert all(r["port"] in ports for r in records)
    if timeout == 60:
        assert len(records) == len(ports), (name, records)
    result = {"name": name, "kinds": kinds, "command": command, "seconds": round(elapsed, 3),
              "connections": counts["connections"], "peak_live_connections": counts["peak"],
              "xml_records": len(records), "records": records,
              "missing_records": sorted(set(ports) - {r["port"] for r in records}),
              "stderr": stderr.decode()}
    print(json.dumps(result), flush=True)
    return result


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--nmap", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    version = await asyncio.create_subprocess_exec(args.nmap, "--version", stdout=asyncio.subprocess.PIPE)
    version_text, _ = await version.communicate()
    results = []
    for name, kinds, timeout in [
        ("fast4", ["ssh"] * 4, 60),
        ("silent3", ["silent"] * 3, 60),
        ("silent4", ["silent"] * 4, 60),
        ("silent5", ["silent"] * 5, 60),
        ("mixed4", ["ssh", "silent", "ssh", "silent"], 60),
        ("timeout4", ["silent"] * 4, 2),
    ]:
        results.append(await run_case(args.nmap, name, kinds, timeout))
    Path(args.output).write_text(json.dumps({"version": version_text.decode(), "cases": results}, indent=2) + "\n")


if __name__ == "__main__":
    asyncio.run(main())
