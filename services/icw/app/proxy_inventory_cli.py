"""Trigger only the server-installed inventory over its protected local socket."""
from __future__ import annotations

import argparse
import http.client
import json
import os
import socket
import sys


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("127.0.0.1", timeout=120)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", required=True, choices=("add", "recheck"),
                        help="add 仅新增服务端清单内缺失节点；recheck 仅复查清单内已有节点")
    parser.add_argument("--socket", default=os.environ.get("PROXY_INVENTORY_ADMIN_SOCKET",
                        "/run/asset-workbench/proxy-inventory-admin.sock"), help="受文件权限保护的本地 Unix socket")
    args = parser.parse_args(argv)
    connection = UnixConnection(args.socket)
    try:
        connection.request("POST", "/api/v1/proxy-pool/sync", json.dumps({"mode": args.mode}),
                           {"Content-Type": "application/json"})
        response = connection.getresponse()
        result = json.loads(response.read())
        ok = response.status == 200 and result.get("status") == "succeeded"
        print(json.dumps(result, ensure_ascii=False), file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    except (OSError, ValueError, http.client.HTTPException):
        print("同步失败：本地管理通道不可用；请检查运维预配置和 socket 权限", file=sys.stderr)
        return 1
    finally:
        connection.close()


if __name__ == "__main__":
    raise SystemExit(main())
