"""Refresh enabled server-configured sources over the protected local socket."""
from __future__ import annotations

import argparse
import http.client
import json
import os
import sys
import time

from app.proxy_inventory_cli import UnixConnection


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", default=os.environ.get("PROXY_INVENTORY_ADMIN_SOCKET",
                        "/run/asset-workbench/proxy-inventory-admin.sock"))
    parser.add_argument("--timeout", type=int, default=600, choices=range(1, 3601), metavar="SECONDS")
    args = parser.parse_args(argv)

    def request(method, path):
        connection = UnixConnection(args.socket)
        try:
            connection.request(method, path)
            response = connection.getresponse()
            data = json.loads(response.read())
            if response.status not in (200, 202):
                raise ValueError(data.get("detail", "来源刷新失败"))
            return data
        finally:
            connection.close()

    try:
        result = request("POST", "/api/v1/proxy-sources/refresh-configured")
        run_id = result["run_id"]
        deadline = time.monotonic() + args.timeout
        while time.monotonic() < deadline:
            result = request("GET", f"/api/v1/proxy-source-runs/{run_id}")
            if result["status"] not in ("queued", "running"):
                print(json.dumps(result, ensure_ascii=False))
                return 0 if result["status"] == "succeeded" else 1
            time.sleep(2)
        print(json.dumps({"run_id": run_id, "status": "timeout", "message": "后台任务继续运行；按 run_id 查询，不要重复提交"}, ensure_ascii=False))
        return 1
    except (OSError, ValueError, KeyError, http.client.HTTPException):
        print("来源刷新失败：检查本地管理通道、已启用来源及 worker 状态", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
