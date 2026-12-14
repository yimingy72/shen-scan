"""Physical-attempt diagnostics: MockTransport, original shared-budget boundary."""
import asyncio
import hashlib
import json
import logging
import socket

import httpx
import pytest

from app.providers import pagination, tianyancha as tyc
from test_shared_investment_budget import budget_database

ROUTES = ["http://user:secret@route-a.invalid:80", "http://user:secret@route-b.invalid:80"]
OK = {"state": "ok", "errorCode": 0, "data": {"result": [{"id": "2", "name": "child"}], "total": 1}}
EMPTY = {"state": "ok", "data": {"result": [], "total": 0}}


class Pool:
    def __init__(self):
        self.claims = []
        self.granted = True

    async def fetchrow(self, sql, scope, limit, window):
        assert "claim_provider_rate_slot" in sql
        assert (limit, window) == (50, 60)
        self.claims.append(scope)
        return {"granted": self.granted, "wait_seconds": 60 if not self.granted else 0}

    async def execute(self, *args):
        pass


@pytest.fixture
def setup(monkeypatch, caplog):
    def blocked(*args, **kwargs):
        raise AssertionError("unexpected socket/DNS")
    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    caplog.set_level(logging.INFO, logger=tyc.__name__)
    pool = Pool()
    tyc.configure_investment_budget(pool)
    tyc.reset_investment_budget()
    tyc.reset_egress_cooldowns()
    pagination._cooldowns.clear()
    yield pool
    tyc.configure_investment_budget(None)
    tyc.reset_investment_budget()
    tyc.reset_egress_cooldowns()
    pagination._cooldowns.clear()


def events(caplog):
    return [json.loads(r.getMessage().split(" ", 1)[1]) for r in caplog.records
            if r.name == tyc.__name__ and r.getMessage().startswith("tyc_investment_attempt ")]


def provider(handler, sent):
    def factory(route):
        async def send(request):
            assert request.method == "POST" and request.url.path == tyc.INVEST_URL
            body = json.loads(request.content)
            assert set(body) == {"gid", "pageNum", "pageSize", "category", "percentLevel", "province"}
            assert body["pageSize"] == "100"
            sent.append((tyc.investment_scope(route), body))
            return await handler(request)
        return httpx.MockTransport(send)
    return tyc.AnonymousTianyancha("https://fixture.invalid", retries=0, proxy=ROUTES,
                                   transport_factory=factory)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,status,payload,error", [
    ("rows", 200, OK, None), ("empty", 200, EMPTY, None),
    # Denial shapes are covered by test_investment_page_retry.py: they no
    # longer end the page on the first exit.
    ("http_error", 429, {}, pagination.ProviderRateLimited),
    ("http_error", 418, {}, tyc.WafBlocked),
    ("http_error", 419, {}, tyc.EgressBanned),
    ("redirect", 302, {}, pagination.ProviderError),
    ("unknown", 200, None, pagination.ProviderError),
    ("unknown", 200, [], pagination.ProviderError),
    ("unknown", 200, {"data": {}}, pagination.ProviderError),
])
async def test_response_semantics(setup, caplog, kind, status, payload, error):
    sent = []
    async def handler(request):
        return httpx.Response(status, json=payload, content=b"not JSON" if payload is None else None,
                              headers={"Retry-After": "90", "traceid": "private-trace",
                                       "Set-Cookie": "session=private-cookie", "Location": "https://unused.invalid"})
    source = provider(handler, sent)
    try:
        if error:
            with pytest.raises(error) as caught:
                await source.investments("328567551", page=2)
            if status == 429:
                assert caught.value.delay == 90
        else:
            rows, total = await source.investments("328567551", page=2)
            assert len(rows) == total == (1 if kind == "rows" else 0)
        logs = events(caplog)
        # Existing 419 policy visits both routes even with retries=0; do not
        # silently change it as part of this diagnostics-only patch.
        expected = 2 if status == 419 else 1
        assert len(logs) == len(sent) == len(setup.claims) == expected
        assert [e["scope"] for e in logs] == setup.claims == [s for s, _ in sent]
        event = logs[0]
        assert event["scope"] == sent[0][0] == setup.claims[0]
        assert (event["gid"], event["page"]) == (328567551, 2)
        assert event["http_status"] == status and event["response_received"]
        assert event["outcome"] == "response" and event["response_kind"] == kind
        assert event["elapsed_ms"] >= 0 and event["retry_after_seconds"] == 90
        assert event["trace_hash"] == hashlib.sha256(b"private-trace").hexdigest()
        assert not event["request_cookie"]
        assert "private-" not in json.dumps(event)
    finally:
        await source.close()


@pytest.mark.asyncio
async def test_two_routes_pages_and_shared_pg(budget_database, caplog):
    pool, _, _ = budget_database
    tyc.configure_investment_budget(pool)
    caplog.set_level(logging.INFO, logger=tyc.__name__)
    sent = []
    async def handler(request):
        return httpx.Response(200, json=EMPTY)
    source = provider(handler, sent)
    try:
        await asyncio.gather(*(source.investments("328567551", page=p) for p in range(1, 5)))
        logs = events(caplog)
        assert len(logs) == len(sent) == 4
        assert len({e["attempt_id"] for e in logs}) == 4
        assert {(e["scope"], e["page"]) for e in logs} == {(s, int(b["pageNum"])) for s, b in sent}
        for route in ROUTES:
            scope = tyc.investment_scope(route)
            used = await pool.fetchval("SELECT used FROM provider_rate_windows WHERE scope=$1", scope)
            assert used == sum(e["scope"] == scope for e in logs) == 2
    finally:
        await source.close()
        tyc.configure_investment_budget(None)


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel", [False, True])
async def test_transport_and_cancellation(setup, caplog, cancel):
    sent = []
    entered = asyncio.Event()
    async def handler(request):
        entered.set()
        if cancel:
            await asyncio.Event().wait()
        raise httpx.ConnectError("secret transport reflection", request=request)
    source = provider(handler, sent)
    try:
        task = asyncio.create_task(source.investments("328567551"))
        await entered.wait()
        if cancel:
            task.cancel()
        with pytest.raises(asyncio.CancelledError if cancel else pagination.ProviderError):
            await task
        [event] = events(caplog)
        assert event["outcome"] == ("cancelled" if cancel else "transport_error")
        assert event["http_status"] is None and not event["response_received"]
        assert len(sent) == len(setup.claims) == 1
        assert not source._client_users
        assert "secret" not in json.dumps(event)
    finally:
        await source.close()


@pytest.mark.asyncio
async def test_budget_denied_is_not_an_attempt(setup, caplog):
    setup.granted = False
    sent = []
    async def handler(request):
        raise AssertionError("must not send")
    source = provider(handler, sent)
    try:
        with pytest.raises(tyc.InvestmentBudgetDeferred):
            await source._investment_packet("POST", tyc.INVEST_URL, json={"gid": "328567551", "pageNum": "1"})
        assert not sent and not events(caplog)
    finally:
        await source.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("code", ["secret" * 10000, {"token": "secret"}, ["secret"], 10**50])
async def test_sensitive_reflection(setup, caplog, code):
    sent = []
    async def handler(request):
        return httpx.Response(200, json={"errorCode": code, "state": {"secret": "secret"},
            "special": ["secret"], "message": "secret", "data": {"result": ["secret"], "total": "secret"}},
            headers={"traceid": "secret", "Set-Cookie": "token=secret"})
    source = provider(handler, sent)
    try:
        with pytest.raises(pagination.ProviderError):
            await source.investments("328567551")
        [event] = events(caplog)
        encoded = json.dumps(event)
        assert "secret" not in encoded and "route-a" not in encoded and len(encoded) < 1500
        assert event["error_code"] is None
        assert event["state"] == event["special"] == "unknown"
        assert len(sent) == len(setup.claims) == 1
    finally:
        await source.close()


@pytest.mark.asyncio
async def test_parser_exception_is_not_swallowed(setup, caplog):
    sent = []
    class UnparseableResponse(httpx.Response):
        def json(self, **kwargs):
            raise RecursionError("fixture parser failure")
    async def handler(request):
        return UnparseableResponse(200, content=b"[]")
    source = provider(handler, sent)
    try:
        with pytest.raises(RecursionError):
            await source.investments("328567551")
        [event] = events(caplog)
        assert event["http_status"] == 200 and event["response_received"]
        assert event["response_kind"] == event["data_type"] == "unknown"
        assert len(sent) == len(setup.claims) == 1
    finally:
        await source.close()


@pytest.mark.asyncio
async def test_logging_failure_preserves_result_and_denial(setup, monkeypatch):
    sent = []
    clock = [1000.0]

    async def fake_sleep(seconds):
        clock[0] += seconds
        await asyncio.sleep(0)

    def broken(*args, **kwargs):
        raise RuntimeError("broken logging handler")
    monkeypatch.setattr(tyc.logger, "info", broken)
    monkeypatch.setattr(tyc, "_invest_clock", lambda: clock[0])
    monkeypatch.setattr(tyc, "_invest_sleep", fake_sleep)

    async def handler(request):
        return httpx.Response(200, json=EMPTY if len(sent) == 1 else {"errorCode": 302004})
    source = provider(handler, sent)
    try:
        assert await source.investments("328567551") == ([], 0)
        with pytest.raises(tyc.TianyanchaInvestmentPageExhausted):
            await source.investments("328567551", page=2)
        # One success plus two full denial rounds on two exits.
        assert len(sent) == len(setup.claims) == 1 + 2 * 2
    finally:
        await source.close()
