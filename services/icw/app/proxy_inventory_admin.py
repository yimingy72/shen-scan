"""Opt-in management server: read-only inventory, private directory, UDS only."""
from __future__ import annotations

import os
import socket
import stat
from pathlib import Path

from app.proxy_inventory import load_inventory
from app.proxy_inventory_access import UnixAdminApp
from app.settings import settings


def management_socket(path: Path) -> socket.socket:
    if not path.is_absolute():
        raise ValueError("管理 socket 必须使用绝对路径")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory = path.parent.lstat()
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid()
            or stat.S_IMODE(directory.st_mode) & 0o077):
        raise ValueError("管理 socket 目录须由当前管理进程所有，权限为 0700")
    # Never unlink an existing live socket or an arbitrary file. An operator
    # may remove a stale socket after confirming its server has stopped.
    if path.exists() or path.is_symlink():
        raise ValueError("管理 socket 已存在，请先确认旧服务已停止")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        # Set the restrictive mode at creation; no permissive bind/chmod race.
        previous_umask = os.umask(0o177)
        try:
            sock.bind(str(path))
        finally:
            os.umask(previous_umask)
        sock.listen(128)
        sock.setblocking(False)
        return sock
    except BaseException:
        sock.close()
        raise


def main(*, require_inventory: bool = True):
    # Refuse disabled/mutable/untrusted config before importing the DB app or
    # starting its lifespan. No TCP listener or administrative bearer secret.
    if require_inventory:
        load_inventory()
    path = Path(settings.proxy_inventory_admin_socket)
    sock = management_socket(path)
    identity = path.lstat().st_ino
    try:
        import uvicorn
        from app.main import app
        uvicorn.run(UnixAdminApp(app), fd=sock.fileno(), proxy_headers=False)
    finally:
        sock.close()
        if path.exists() and path.lstat().st_ino == identity:
            path.unlink()


if __name__ == "__main__":
    main()
