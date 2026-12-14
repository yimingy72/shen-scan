"""Kernel-protected Unix-socket management channel, not a client assertion."""
from urllib.parse import urlsplit

from fastapi import Request


CHANNEL_SCOPE = "workbench.inventory.unix_admin"


class UnixAdminApp:
    """Only the dedicated Unix-socket launcher installs this ASGI marker.

    A TCP listener, X-Forwarded-For, cookie, header or JSON field cannot grant
    it. Even an accidentally TCP-served wrapper refuses TCP request scopes.
    """
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope.get("server") is None and scope.get("client") is None:
            scope = {**scope, CHANNEL_SCOPE: True}
        await self.app(scope, receive, send)


def is_inventory_admin(request: Request) -> bool:
    if (request.scope.get(CHANNEL_SCOPE) is not True
            or request.scope.get("server") is not None or request.scope.get("client") is not None):
        return False
    # A browser may reach the socket through an authenticated SSH forward.
    # Restrict Host + Origin as well, to reject DNS rebinding and CSRF from
    # another site or localhost port; CLI uses the same literal loopback Host.
    host = request.headers.get("host", "")
    try:
        target = urlsplit("http://" + host)
        if (target.hostname not in {"127.0.0.1", "::1"} or target.username or target.password
                or target.path or target.query or target.fragment):
            return False
        _ = target.port
        origin = request.headers.get("origin")
        if origin and origin != "http://" + host:
            return False
    except ValueError:
        return False
    return request.headers.get("sec-fetch-site") in (None, "same-origin", "none")
