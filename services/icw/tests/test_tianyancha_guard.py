"""Guard contracts for the Tianyancha adapter: no fake success, no blind retries.

Every test here maps to a measured production shape (see the audit/rate report):
HTTP 200 blocks, HTTP 419/418 blocks, the 60/minute investment quota, and the
page ceiling that must surface as an explicitly incomplete result.
"""

import httpx
import pytest

import app.providers.tianyancha as tianyancha
from app.providers.pagination import IncompletePagination, ProviderError, ProviderRateLimited
from app.providers.tianyancha import (
    AnonymousTianyancha,
    EgressBanned,
    TianyanchaInvestQuotaExhausted,
    TianyanchaLoginRequired,
    TianyanchaAccessUnconfirmed,
    TianyanchaAccessDenied,
    WafBlocked,
)
from app.settings import settings


@pytest.fixture(autouse=True)
def _reset_guard_state():
    tianyancha.reset_egress_cooldowns()
    tianyancha.reset_investment_budget()
    tianyancha.configure_investment_budget(None)
    yield
    tianyancha.reset_egress_cooldowns()
    tianyancha.reset_investment_budget()
    tianyancha.configure_investment_budget(None)


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


async def build_provider(handler, proxy="", retries: int = 4) -> AnonymousTianyancha:
    """Provider whose every exit answers through the same in-memory handler."""
    provider = AnonymousTianyancha(
        "https://example.test",
        proxy=proxy,
        retries=retries,
        transport_factory=lambda route: httpx.MockTransport(handler),
    )
    return provider


def install_fake_invest_clock(monkeypatch, start: float = 1000.0) -> tuple[FakeClock, list]:
    clock = FakeClock(start)
    sleeps: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock.now += seconds

    monkeypatch.setattr(tianyancha, "_invest_clock", clock)
    monkeypatch.setattr(tianyancha, "_invest_sleep", fake_sleep)
    return clock, sleeps


@pytest.mark.asyncio
async def test_mustlogin_state_raises_and_is_not_retried(monkeypatch):
    seen = []
    rotations = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={
            "state": "warn",
            "special": "mustlogin",
            "message": "登录后，可查看更多信息",
            "data": {"companyList": []},
        })

    provider = await build_provider(handler, proxy="http://proxy.test:8080")
    monkeypatch.setattr(provider, "_rotate_proxy", lambda: rotations.append(True))

    try:
        with pytest.raises(TianyanchaLoginRequired, match="登录"):
            await provider.search("目标公司")
        assert len(seen) == 1
        assert rotations == []
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_302004_with_explicit_login_retries_a_healthy_alternative():
    routes = ["http://quota.test:8080", "http://clean.test:8080"]
    sent: list[str] = []

    def factory(route: str):
        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(route)
            if route == "http://quota.test:8080":
                return httpx.Response(200, json={
                    "state": "error",
                    "errorCode": 302004,
                    "message": "请登录以使用完整功能",
                })
            return httpx.Response(200, json={
                "state": "ok",
                "data": {
                    "result": [{"id": "child-1", "name": "子公司", "percent": "60%"}],
                    "total": 1,
                },
            })
        return httpx.MockTransport(handler)

    provider = AnonymousTianyancha(
        "https://example.test", proxy=routes, transport_factory=factory
    )
    try:
        rows, total = await provider.investments("1")
        assert total == 1 and rows[0].external_id == "child-1"
        assert sent == ["http://quota.test:8080", "http://clean.test:8080"]
        # The refusing exit cools briefly for other pages; it does not create
        # a fake quota strike and the page itself already succeeded.
        assert tianyancha.investment_cooldown_remaining("http://quota.test:8080") > 0
        assert tianyancha.investment_quota_strikes("http://quota.test:8080") == 0
        assert tianyancha.investment_quota_strikes("http://clean.test:8080") == 0
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_bare_302004_retries_every_exit_then_proves_exhaustion(monkeypatch):
    _, sleeps = install_fake_invest_clock(monkeypatch)
    routes = ["http://a.test:8080", "http://b.test:8080", "http://c.test:8080"]
    sent: list[str] = []

    def factory(route: str):
        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(route)
            return httpx.Response(200, json={
                "state": "error",
                "errorCode": 302004,
                "message": "未取得数据",
            })
        return httpx.MockTransport(handler)

    provider = AnonymousTianyancha(
        "https://example.test", proxy=routes, transport_factory=factory
    )
    try:
        with pytest.raises(tianyancha.TianyanchaInvestmentPageExhausted) as error:
            await provider.investments("1")
        message = str(error.value)
        assert "600 秒" in message and "拒绝" in message
        assert "配额" not in message and "登录" not in message
        assert error.value.error_code == "302004"
        assert sent == routes + routes
        assert sleeps == [tianyancha.INVEST_PAGE_RETRY_BASE_SECONDS]
        assert len(error.value.evidence) == len(routes)
        assert all(tianyancha.investment_cooldown_remaining(route) > 0 for route in routes)
        assert all(tianyancha.investment_quota_strikes(route) == 0 for route in routes)
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_bare_302004_retries_all_exits_not_the_legacy_quota_limit(monkeypatch):
    monkeypatch.setattr(settings, "tianyancha_invest_quota_retries", 2)
    install_fake_invest_clock(monkeypatch)
    routes = [f"http://quota-{index}.test:8080" for index in range(5)]
    sent: list[str] = []

    def factory(route: str):
        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(route)
            return httpx.Response(200, json={
                "state": "error",
                "errorCode": 302004,
                "message": "未取得数据",
            })
        return httpx.MockTransport(handler)

    provider = AnonymousTianyancha(
        "https://example.test", proxy=routes, transport_factory=factory
    )
    try:
        with pytest.raises(tianyancha.TianyanchaInvestmentPageExhausted):
            await provider.investments("1")
        # The legacy TIANYANCHA_INVEST_QUOTA_RETRIES limit no longer caps a
        # page-local denial round; two full rounds cover all five exits.
        assert sent == routes + routes
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_investment_mustlogin_retries_another_exit_without_rotation(monkeypatch):
    routes = ["http://wall.test:8080", "http://clean.test:8080"]
    sent: list[str] = []
    rotations: list[bool] = []

    def factory(route: str):
        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(route)
            if route == "http://wall.test:8080":
                return httpx.Response(200, json={
                    "state": "warn",
                    "special": "mustlogin",
                    "message": "登录后，可查看更多信息",
                    "data": {"result": []},
                })
            return httpx.Response(200, json={"state": "ok", "data": {"result": []}})
        return httpx.MockTransport(handler)

    provider = AnonymousTianyancha(
        "https://example.test", proxy=routes, transport_factory=factory
    )
    monkeypatch.setattr(provider, "_rotate_proxy", lambda: rotations.append(True))
    try:
        assert await provider.investments("1") == ([], None)
        assert sent == ["http://wall.test:8080", "http://clean.test:8080"]
        assert rotations == []
        assert tianyancha.investment_cooldown_remaining("http://wall.test:8080") > 0
    finally:
        await provider.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("status,payload,exception", [
    (200, {"state": "error", "errorCode": 302004, "data": {"token": "private"}}, TianyanchaAccessUnconfirmed),
    (200, {"state": "mustlogin", "errorCode": 302004}, TianyanchaLoginRequired),
    (403, {}, TianyanchaAccessDenied),
    (429, {}, ProviderRateLimited),
])
async def test_search_access_failure_stops_once_with_multiple_routes(
    monkeypatch, status, payload, exception
):
    sent = []
    def factory(route):
        def respond(request):
            sent.append((route, request))
            return httpx.Response(status, json=payload, headers={"Retry-After": "3600"})
        return httpx.MockTransport(respond)
    provider = AnonymousTianyancha("https://fixture.test", retries=4,
        proxy=["http://a.test:8080", "http://b.test:8080"], transport_factory=factory)
    async def forbidden():
        pytest.fail("A terminal access response must not rotate or reset the route")
    monkeypatch.setattr(provider, "_rotate_proxy", forbidden)
    try:
        with pytest.raises(exception) as caught:
            await provider.search("fixture")
        assert len(sent) == 1 and not caught.value.retryable
        if status == 429:
            assert caught.value.delay == 3600
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_investment_denial_stops_after_two_full_exit_rounds(monkeypatch):
    install_fake_invest_clock(monkeypatch)
    sent = []
    def factory(route):
        def respond(request):
            sent.append((route, request))
            return httpx.Response(403)
        return httpx.MockTransport(respond)
    provider = AnonymousTianyancha("https://fixture.test", retries=4,
        proxy=["http://a.test:8080", "http://b.test:8080"], transport_factory=factory)
    try:
        with pytest.raises(tianyancha.TianyanchaInvestmentPageExhausted) as caught:
            await provider.investments("fixture")
        assert len(sent) == 4 and not caught.value.retryable
        assert caught.value.attempts == 4
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_unconfirmed_investment_page_is_retried_then_incomplete(monkeypatch):
    install_fake_invest_clock(monkeypatch)
    calls = []
    def respond(request):
        calls.append(request)
        return httpx.Response(200, json={"state": "error", "errorCode": 302004})
    provider = await build_provider(respond, proxy=["http://a.test:8080", "http://b.test:8080"])
    try:
        with pytest.raises(IncompletePagination, match="拒绝"):
            await provider.all_pages(lambda page: provider.investments("fixture", page))
        # Two exits, two full denial rounds; the page is only failed after the
        # persistent-denial proof.
        assert len(calls) == 4
    finally:
        await provider.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("retry_after,minimum", [("invalid", 60), ("3600", 3600), ("8", 8),
    ("Sat, 01 Jan 2050 00:00:00 GMT", 3600)])
async def test_429_preserves_fallback_and_long_retry_after(retry_after, minimum):
    calls = []
    def respond(request):
        calls.append(request)
        return httpx.Response(429, headers={"Retry-After": retry_after})
    provider = await build_provider(respond)
    try:
        with pytest.raises(ProviderRateLimited) as caught:
            await provider.search("fixture")
        assert len(calls) == 1 and caught.value.delay >= minimum
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_http_419_cools_and_retries_the_same_page_on_a_healthy_exit(monkeypatch):
    seen = []
    rotations = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if len(seen) > 1:
            return httpx.Response(200, json={"state": "ok", "data": {"companyList": [{"id": "1", "name": "目标公司"}]}})
        return httpx.Response(419, json={
            "errorCode": 301000,
            "state": "error",
            "message": "bannedLocation",
        })

    provider = await build_provider(
        handler, proxy=["http://ban.test:8080", "http://ok.test:8080"]
    )
    original_rotate = provider._rotate_proxy

    async def tracking_rotate() -> None:
        rotations.append(provider.current_proxy)
        await original_rotate()

    monkeypatch.setattr(provider, "_rotate_proxy", tracking_rotate)

    try:
        assert (await provider.search("目标公司"))[0].name == "目标公司"
        assert len(seen) == 2
        assert seen[0].url == seen[1].url
        assert rotations == ["http://ban.test:8080"]
        assert provider.current_proxy == "http://ok.test:8080"
        assert tianyancha.egress_cooldown_remaining("http://ban.test:8080") > 0
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_http_418_cools_and_rotates_the_exit_without_retry(monkeypatch):
    seen = []
    rotations = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(418, text="<html><title>天眼查</title>WAF</html>")

    provider = await build_provider(
        handler, proxy=["http://waf.test:8080", "http://ok.test:8080"]
    )
    original_rotate = provider._rotate_proxy

    async def tracking_rotate() -> None:
        rotations.append(provider.current_proxy)
        await original_rotate()

    monkeypatch.setattr(provider, "_rotate_proxy", tracking_rotate)

    try:
        with pytest.raises(WafBlocked) as error:
            await provider.search("目标公司")
        assert "418" in str(error.value)
        assert error.value.route == "http://waf.test:8080"
        assert len(seen) == 1
        assert rotations == ["http://waf.test:8080"]
        assert tianyancha.egress_cooldown_remaining("http://waf.test:8080") > 0
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_rotation_skips_a_banned_exit_even_when_the_current_one_is_healthy():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"state": "ok", "data": {"result": []}})

    provider = await build_provider(
        handler,
        proxy=["http://first.test:8080", "http://ban.test:8080", "http://third.test:8080"],
    )
    tianyancha.cooldown_egress("http://ban.test:8080")
    try:
        await provider._rotate_proxy()
        # The cursor was on a healthy exit, but the next hop is banned: the
        # rotation must not walk straight into it.
        assert provider.current_proxy == "http://third.test:8080"
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_search_ok_without_company_list_is_an_error():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={
            "state": "ok",
            "traceId": "trace-1",
            "data": {"searchVersion": "v4"},
        })

    provider = await build_provider(handler)
    try:
        with pytest.raises(ProviderError, match="companyList"):
            await provider.search("目标公司")
        assert len(seen) == 1
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_search_ok_without_data_is_an_error():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"state": "ok"})

    provider = await build_provider(handler)
    try:
        with pytest.raises(ProviderError, match="data"):
            await provider.search("目标公司")
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_investments_ok_without_result_is_an_error():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"state": "ok", "data": {"total": 0}})

    provider = await build_provider(handler)
    try:
        with pytest.raises(ProviderError, match="result"):
            await provider.investments("1")
        assert len(seen) == 1
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_investments_total_contradicts_rows_is_an_error():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "state": "ok",
            "data": {"result": [{"id": "1", "name": "子公司"}], "total": 0},
        })

    provider = await build_provider(handler)
    try:
        with pytest.raises(ProviderError, match="自相矛盾"):
            await provider.investments("1")
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_unknown_business_error_code_is_surfaced():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "state": "error",
            "errorCode": 10003,
            "message": "系统异常",
            "data": None,
        })

    provider = await build_provider(handler, retries=0)
    try:
        with pytest.raises(ProviderError) as error:
            await provider.investments("1")
        assert "10003" in str(error.value)
        assert "系统异常" in str(error.value)
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_ordinary_business_error_still_retries():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if len(seen) < 3:
            return httpx.Response(200, json={
                "state": "warn",
                "message": "请稍后重试",
                "errorCode": 0,
            })
        return httpx.Response(200, json={
            "state": "ok",
            "data": {"companyList": [{"id": "1", "name": "目标公司"}]},
        })

    provider = await build_provider(handler)
    try:
        selected, _ = await provider.search("目标公司")
        assert selected.external_id == "1"
        assert len(seen) == 3
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_investment_budget_defaults_below_the_measured_limit():
    # Provider allows 60 responses/minute/exit; plan for 50 to keep a margin.
    assert settings.tianyancha_invest_max_per_minute == 60
    assert settings.tianyancha_invest_budget_per_minute == 50
    assert tianyancha.investment_budget() == 50


@pytest.mark.asyncio
async def test_rotation_during_the_budget_wait_still_sends_through_the_pinned_exit(monkeypatch):
    sent = []
    bought = []

    def factory(route):
        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(route)
            return httpx.Response(200, json={"state": "ok", "data": {"result": []}})
        return httpx.MockTransport(handler)

    provider = AnonymousTianyancha(
        "https://example.test",
        proxy=["http://first.test:8080", "http://second.test:8080"],
        transport_factory=factory,
    )

    async def reserve_for_rotation(route, *, limit=None, wait=True):
        bought.append(route)
        # Simulate another task rotating the exit while this request waits for
        # its budget slot.
        await provider._rotate_proxy()
        return 0.0

    monkeypatch.setattr(tianyancha, "reserve_investment_slot", reserve_for_rotation)

    try:
        rows, total = await provider.investments("1")
        assert rows == [] and total is None
        assert bought == ["http://first.test:8080"]
        # The request left through the exit that paid, not through whatever
        # the cursor points at after the rotation.
        assert sent == bought
        assert provider.current_proxy == "http://second.test:8080"
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_investment_budget_is_charged_to_the_exit_that_carries_the_request(monkeypatch):
    """P0: one exit per client, so the ticket and the packet share an exit.

    The old code handed every route to one round-robin ``ProxyPoolTransport``
    while ``reserve_investment_slot`` was charged to ``_proxy_routes[index]``,
    so the budget landed on an exit that never sent anything.
    """
    routes = ["http://first.test:8080", "http://second.test:8080", "http://third.test:8080"]
    sent: list[str] = []
    bought: list[str] = []

    def factory(route: str):
        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(route)
            return httpx.Response(200, json={"state": "ok", "data": {"result": []}})
        return httpx.MockTransport(handler)

    provider = AnonymousTianyancha(
        "https://example.test", proxy=routes, transport_factory=factory
    )

    async def record_ticket(route, *, limit=None, wait=True):
        bought.append(route)
        return 0.0

    monkeypatch.setattr(tianyancha, "reserve_investment_slot", record_ticket)
    try:
        for _ in range(6):
            rows, total = await provider.investments("1")
            assert rows == [] and total is None
            await provider._rotate_proxy()
    finally:
        await provider.close()

    assert len(sent) == len(bought) == 6
    assert [(ticket, packet) for ticket, packet in zip(bought, sent) if ticket != packet] == []
    # The rotation really did spread the six pages over every exit, so the
    # assertion above is not a constant-exit coincidence.
    assert set(sent) == set(routes)


@pytest.mark.asyncio
async def test_cooled_down_exit_is_not_selected_for_the_next_investment_page(monkeypatch):
    routes = ["http://wall.test:8080", "http://clean.test:8080"]
    sent: list[str] = []
    bought: list[str] = []

    def factory(route: str):
        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(route)
            if route == "http://wall.test:8080":
                return httpx.Response(200, json={
                    "state": "error",
                    "errorCode": 302004,
                    "message": "请登录以使用完整功能",
                })
            return httpx.Response(200, json={"state": "ok", "data": {"result": []}})
        return httpx.MockTransport(handler)

    provider = AnonymousTianyancha(
        "https://example.test", proxy=routes, transport_factory=factory
    )

    async def record_ticket(route, *, limit=None, wait=True):
        bought.append(route)
        return 0.0

    monkeypatch.setattr(tianyancha, "reserve_investment_slot", record_ticket)
    tianyancha.cool_down_investment_quota(routes[0], 60)
    try:
        rows, total = await provider.investments("1")
        assert rows == [] and total is None
        assert sent == ["http://clean.test:8080"]
        assert tianyancha.investment_cooldown_remaining("http://wall.test:8080") > 0

        # The exit that hit the quota must not be picked again while a healthy
        # exit is available, even on later pages.
        for _ in range(3):
            rows, total = await provider.investments("1")
            assert rows == [] and total is None
        assert sent == ["http://clean.test:8080"] * 4
        assert bought == sent
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_send_uses_an_explicit_route_without_rereading_current_proxy(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "state": "ok",
            "data": {"companyList": [{"id": "1", "name": "目标公司"}]},
        })

    provider = await build_provider(handler)

    def forbidden(self):
        raise AssertionError("current_proxy must not be read for a pinned route")

    monkeypatch.setattr(type(provider), "current_proxy", property(forbidden))
    try:
        data = await provider._send(
            "POST", tianyancha.SEARCH_URL, route="http://pinned.test:8080",
            json={"key": "目标公司"},
        )
        assert data["state"] == "ok"
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_61st_investment_request_waits_instead_of_being_sent(monkeypatch):
    monkeypatch.setattr(settings, "tianyancha_invest_max_per_minute", 60)
    monkeypatch.setattr(settings, "tianyancha_invest_budget_per_minute", 60)
    _, sleeps = install_fake_invest_clock(monkeypatch)
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"state": "ok", "data": {"result": []}})

    provider = await build_provider(handler)
    try:
        for _ in range(60):
            rows, total = await provider.investments("1")
            assert rows == [] and total is None
        assert len(seen) == 60
        assert sleeps == []
        await provider.investments("1")
        assert len(seen) == 61
        assert sum(sleeps) >= 59.9
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_repeated_bare_302004_never_invents_quota_strikes(monkeypatch):
    clock, sleeps = install_fake_invest_clock(monkeypatch, start=2000.0)
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={
            "state": "error",
            "errorCode": 302004,
            "message": "未取得数据",
        })

    provider = await build_provider(handler)
    try:
        with pytest.raises(tianyancha.TianyanchaInvestmentPageExhausted):
            await provider.investments("1")
        assert len(seen) == 2  # Initial round + one recent retry round.
        assert sleeps == [tianyancha.INVEST_PAGE_RETRY_BASE_SECONDS]
        assert tianyancha.investment_cooldown_remaining("") > 0
        assert tianyancha.investment_quota_strikes("") == 0

        # A later independent request waits for the short denial cooldown and
        # still proves persistence with two fresh denials, never a quota strike.
        clock.now += tianyancha.INVEST_QUOTA_RECOVERY_SECONDS
        with pytest.raises(tianyancha.TianyanchaInvestmentPageExhausted):
            await provider.investments("1")
        assert len(seen) == 4
        assert tianyancha.investment_quota_strikes("") == 0
        assert tianyancha.investment_cooldown_remaining("") > 0
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_short_first_page_with_smaller_server_width_is_not_truncated():
    calls = []
    pages = {
        page: [
            {"id": f"{prefix}{index}", "name": f"子公司{prefix}{index}"}
            for index in range(20)
        ]
        for page, prefix in ((1, "a"), (2, "b"), (3, "c"))
    }
    pages[4] = []

    async def fetch(page: int):
        calls.append(page)
        return [
            tianyancha.Investment(row["name"], row["id"], None, row)
            for row in pages[page]
        ], None

    provider = AnonymousTianyancha("https://example.test")
    try:
        # The request asks for 100 rows, the source serves 20 per page.
        rows = await provider.all_pages(fetch)
        assert len(rows) == 60
        assert calls == [1, 2, 3, 4]
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_page_ceiling_reports_an_incomplete_result(monkeypatch):
    monkeypatch.setattr(settings, "tianyancha_max_pages", 2)
    calls = []

    async def fetch(page: int):
        calls.append(page)
        return [
            tianyancha.Investment(str(index), str(index), None, {"id": str(index)})
            for index in range((page - 1) * 20, page * 20)
        ], 100

    provider = AnonymousTianyancha("https://example.test")
    try:
        with pytest.raises(IncompletePagination) as error:
            await provider.all_pages(fetch)
        assert len(error.value.rows) == 40
        assert "超过显式页数限制 2" in str(error.value)
        assert "分页结果不完整" in str(error.value)
        assert max(calls) == 2
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_page_ceiling_also_applies_without_a_total():
    calls = []

    async def fetch(page: int):
        calls.append(page)
        return [
            tianyancha.Investment(str(index), str(index), None, {"id": str(index)})
            for index in range((page - 1) * 2, page * 2)
        ], None

    provider = AnonymousTianyancha("https://example.test")
    try:
        with pytest.raises(IncompletePagination) as error:
            await provider.all_pages(fetch, page_size=2, max_pages=3)
        assert len(error.value.rows) == 6
        assert calls == [1, 2, 3]
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_non_retryable_block_stops_scheduling_remaining_windows():
    calls = []

    async def fetch(page: int):
        calls.append(page)
        if page == 2:
            raise EgressBanned("天眼查出口被地域封禁（HTTP 419）", route="http://ban.test:8080")
        return [tianyancha.Investment(str(page), str(page), None, {"id": str(page)})], 9

    provider = AnonymousTianyancha("https://example.test")
    try:
        with pytest.raises(IncompletePagination) as error:
            await provider.all_pages(fetch, page_size=1)
        assert "拒绝继续读取" in str(error.value)
        assert max(calls) == 5
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_repeated_short_pages_remain_a_hard_error():
    async def fetch(page: int):
        return [
            tianyancha.Investment(str(index), str(index), None, {"id": str(index)})
            for index in range(3)
        ], None

    provider = AnonymousTianyancha("https://example.test")
    try:
        with pytest.raises(IncompletePagination, match="分页重复"):
            await provider.all_pages(fetch)
    finally:
        await provider.close()
