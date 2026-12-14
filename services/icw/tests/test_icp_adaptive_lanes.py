"""Adaptive ICP lane count driven by the observed cold-page ratio.

Measured on the 2026-12 deployment (70 socks5 exits, 40 lanes, 2547 companies):
2546 ICP queries took 1231 s (2.1 pages/s). 1005 pages (38%) were cold
(JSL + captcha re-handshake, 14-16 s), 1629 (62%) were warm (3.5 s). One page
per lane every 19.3 s against a 20 s / 5-use YMICP auth TTL is exactly why so
many pages found their session expired: too many lanes make the pool slower.

These tests pin the replacement: a feedback controller over a sliding window of
``page_kind`` observations, a dynamic gate that keeps the worker pool at the
ceiling, debounced adjustments, bounded lane counts, and the old fixed behaviour
when ``icp_lane_adaptive`` is off.
"""
from __future__ import annotations

import asyncio
import json
import logging
from uuid import uuid4

import pytest

from app import miit
from proxy_helpers import proxy_config

COLD, WARM = "cold", "warm"


class _Clock:
    """Injectable monotonic clock: the controller must not need a real loop."""

    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def _controller(ceiling=40, *, clock=None, enabled=True, window=50, interval=30.0):
    return miit._IcpLaneController(
        ceiling,
        enabled=enabled,
        cold_ratio_high=0.30,
        cold_ratio_low=0.10,
        adjust_interval_seconds=interval,
        window=window,
        clock=clock or _Clock(),
    )


def _feed(controller, kinds, *, pending=0, saturated=False):
    """Record a run of observations and return the last adjustment made."""
    adjustment = None
    for kind in kinds:
        outcome = controller.observe(kind, pending=pending, saturated=saturated)
        if outcome is not None:
            adjustment = outcome
    return adjustment


# --- controller decisions ---------------------------------------------------


def test_forty_percent_cold_over_a_full_window_shrinks_lanes():
    controller = _controller(40, window=50)
    kinds = [COLD] * 20 + [WARM] * 30
    adjustment = _feed(controller, kinds)

    assert adjustment is not None
    assert (adjustment.previous, adjustment.current) == (40, 32)  # 40 x 0.8
    assert adjustment.cold_ratio == pytest.approx(0.4)
    assert adjustment.window == 50
    assert controller.lanes == 32
    assert controller.adjustments == 1


def test_cold_ratio_above_threshold_scales_by_point_eight_every_interval():
    clock = _Clock()
    controller = _controller(20, window=10, clock=clock)
    assert _feed(controller, [COLD] * 10).current == 16  # 20 x 0.8
    clock.now += 31
    assert _feed(controller, [COLD] * 10).current == 12  # 16 x 0.8
    clock.now += 31
    assert _feed(controller, [COLD] * 10).current == 9  # 12 x 0.8 = 9.6 -> 9
    assert controller.lanes == 9


def test_mostly_warm_pages_with_a_backlogged_queue_grow_lanes():
    clock = _Clock()
    controller = _controller(40, window=10, clock=clock)
    assert _feed(controller, [COLD] * 4 + [WARM] * 6).current == 32  # 40 x 0.8

    # Warm pages flush the cold ones out of the window while the debounce is
    # still running, so they cannot shrink the pool again.
    assert _feed(controller, [WARM] * 10) is None

    clock.now += 31
    adjustment = _feed(controller, [WARM], pending=812, saturated=True)
    assert adjustment is not None
    assert (adjustment.previous, adjustment.current) == (32, 40)  # 32 x 1.25
    assert adjustment.cold_ratio == pytest.approx(0.0)
    assert adjustment.pending == 812


def test_growth_needs_both_backlog_and_saturation():
    clock = _Clock()
    controller = _controller(50, window=10, clock=clock)
    assert _feed(controller, [COLD] * 4 + [WARM] * 6).current == 40
    assert _feed(controller, [WARM] * 10) is None  # debounced window flush

    # 0% cold but nothing queued: adding lanes would only spread the same work.
    clock.now += 31
    assert _feed(controller, [WARM] * 10, pending=0, saturated=False) is None
    assert controller.lanes == 40
    # 0% cold, backlog behind the lanes, but a lane was idle recently.
    clock.now += 31
    assert _feed(controller, [WARM] * 10, pending=500, saturated=False) is None
    assert controller.lanes == 40
    # 0% cold, backlog, no idle lane: grow.
    clock.now += 31
    assert _feed(controller, [WARM] * 10, pending=500, saturated=True).current == 50


def test_adjustments_are_debounced_inside_the_interval():
    clock = _Clock()
    controller = _controller(40, window=10, clock=clock)
    assert _feed(controller, [COLD] * 10).current == 32

    # A fresh window of cold pages would shrink again, but the interval has
    # not elapsed: no second adjustment and no log.
    clock.now += 29.9
    assert _feed(controller, [COLD] * 10) is None
    assert controller.lanes == 32
    assert controller.adjustments == 1

    # Exactly at the interval boundary a new decision is allowed.
    clock.now += 0.1
    assert _feed(controller, [COLD] * 10).current == 25
    assert controller.adjustments == 2


def test_a_partial_window_never_adjusts():
    controller = _controller(40, window=50)
    assert _feed(controller, [COLD] * 49) is None
    assert controller.window_full is False
    assert controller.lanes == 40
    assert _feed(controller, [COLD]).current == 32
    assert controller.window_full is True


def test_lane_count_never_leaves_one_and_the_pool_ceiling():
    # Shrinking from one lane is a no-op, not a zero-lane run.
    clock = _Clock()
    one = _controller(1, window=10, clock=clock)
    assert _feed(one, [COLD] * 10) is None
    assert one.lanes == 1
    assert one.adjustments == 0

    # Growing at the ceiling is a no-op and must not restart the debounce.
    full = _controller(40, window=10, clock=clock)
    assert _feed(full, [WARM] * 10, pending=900, saturated=True) is None
    assert full.lanes == 40
    assert full.adjustments == 0

    # Very high ceilings still stop at the configured pool width.
    wide_clock = _Clock()
    wide = _controller(120, window=10, clock=wide_clock)
    assert _feed(wide, [COLD] * 10).current == 96
    assert _feed(wide, [WARM] * 10) is None  # debounced window flush
    wide_clock.now += 31
    assert _feed(wide, [WARM], pending=900, saturated=True).current == 120


def test_adaptive_disabled_keeps_the_old_fixed_lane_count():
    controller = _controller(40, window=10, enabled=False)
    for _ in range(5):
        assert _feed(controller, [COLD] * 10, pending=900, saturated=True) is None
        assert _feed(controller, [WARM] * 10, pending=900, saturated=True) is None
    assert controller.lanes == 40
    assert controller.adjustments == 0


def test_unknown_page_kinds_are_not_lane_evidence():
    controller = _controller(20, window=10)
    assert _feed(controller, [None, "unknown", ""] * 5) is None
    assert len(controller.samples) == 0
    assert controller.lanes == 20


# --- dynamic gate -----------------------------------------------------------


@pytest.mark.asyncio
async def test_gate_caps_concurrency_and_follows_adjustments():
    # Eight workers, three lanes: the gate, not the pool, is the limit.
    gate = miit._IcpLaneGate(3, capacity=8)
    peak = 0
    active = 0
    release = asyncio.Event()

    async def worker():
        nonlocal peak, active
        await gate.acquire()
        try:
            active += 1
            peak = max(peak, active)
            await release.wait()
        finally:
            active -= 1
            await gate.release()

    tasks = [asyncio.create_task(worker()) for _ in range(8)]
    await asyncio.sleep(0.05)
    assert peak == 3
    assert gate.waiting == 5
    assert gate.saturated_recently(0) is True

    # Growing wakes parked workers immediately.
    await gate.set_lanes(5)
    await asyncio.sleep(0.05)
    assert peak == 5

    # Shrinking never revokes in-flight permits; new work waits for a free one.
    await gate.set_lanes(2)
    await asyncio.sleep(0.05)
    assert gate.in_use == 5

    release.set()
    await asyncio.gather(*tasks)
    assert gate.in_use == 0
    assert gate.lanes == 2


@pytest.mark.asyncio
async def test_gate_never_goes_below_one_lane():
    gate = miit._IcpLaneGate(4, capacity=8)
    await gate.set_lanes(0)
    assert gate.lanes == 1
    await gate.set_lanes(-3)
    assert gate.lanes == 1


@pytest.mark.asyncio
async def test_gate_is_a_no_op_while_lanes_cover_the_worker_pool():
    # A disabled controller (or one still at the ceiling) must behave exactly
    # like the old fixed worker pool: permits never park anyone.
    gate = miit._IcpLaneGate(4, capacity=4)
    assert gate.limited is False
    peak = 0
    active = 0
    release = asyncio.Event()

    async def worker():
        nonlocal peak, active
        await gate.acquire()
        try:
            active += 1
            peak = max(peak, active)
            await release.wait()
        finally:
            active -= 1
            await gate.release()

    tasks = [asyncio.create_task(worker()) for _ in range(4)]
    await asyncio.sleep(0.01)
    assert peak == 4
    assert gate.waiting == 0
    assert gate.saturated_recently(30) is False
    release.set()
    await asyncio.gather(*tasks)
    assert gate.in_use == 0

    # One adjustment below the pool size turns the gate into a real limit.
    await gate.set_lanes(3)
    assert gate.limited is True


# --- collect pipeline integration ------------------------------------------


class _Repo:
    def __init__(self, proxies=4):
        self.proxies = proxies
        self.results = []
        self.cache_writes = []
        self.companies = []
        self.stats = []

    async def get_runtime_config(self):
        return proxy_config(self.proxies)

    async def register_icp_companies(self, run_id, names):
        return None

    async def update_icp_company(self, *args, **kwargs):
        self.companies.append((args, kwargs))

    async def add_icp_cache_stats(self, run_id, hits, live):
        self.stats.append((run_id, hits, live))

    async def upsert_entity(self, provider, external_id, name, payload):
        return uuid4()

    async def add_result(self, *args):
        self.results.append(args)

    async def upsert_icp_company_cache(self, *args):
        self.cache_writes.append(args)


def _prepare(monkeypatch, *, concurrency, window, adaptive=True, interval=30.0):
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", concurrency)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_lane_adaptive", adaptive)
    monkeypatch.setattr(miit.settings, "icp_lane_window", window)
    monkeypatch.setattr(miit.settings, "icp_lane_cold_ratio_high", 0.30)
    monkeypatch.setattr(miit.settings, "icp_lane_cold_ratio_low", 0.10)
    monkeypatch.setattr(miit.settings, "icp_lane_adjust_interval_seconds", interval)


def _adjust_events(caplog) -> list[dict]:
    events = []
    for record in caplog.records:
        message = record.getMessage()
        if message.startswith("icp_lane_adjust="):
            events.append(json.loads(message.split("=", 1)[1]))
    return events


def _capture_controller(monkeypatch) -> list[miit._IcpLaneController]:
    created: list[miit._IcpLaneController] = []
    original = miit._IcpLaneController

    class Capturing(original):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            created.append(self)

    monkeypatch.setattr(miit, "_IcpLaneController", Capturing)
    return created


@pytest.mark.asyncio
async def test_cold_pages_reduce_the_live_lane_count(monkeypatch, caplog):
    _prepare(monkeypatch, concurrency=5, window=10)
    created = _capture_controller(monkeypatch)
    # 4 cold pages per 10 (40%): above icp_lane_cold_ratio_high = 0.30.
    pattern = [COLD, WARM, COLD, WARM, COLD, WARM, COLD, WARM, WARM, WARM]
    calls = 0

    async def fetch(client, name, page, **kwargs):
        nonlocal calls
        kind = pattern[calls % len(pattern)]
        calls += 1
        return {"rows": [], "pages": 1, "total": 0,
                "diagnostics": {"page_kind": kind, "auth_reason": "ttl" if kind == COLD else None}}

    monkeypatch.setattr(miit, "_fetch_page", fetch)
    caplog.set_level(logging.INFO, logger="app.miit")

    errors = await asyncio.wait_for(
        miit._collect_icp(_Repo(5), uuid4(), [f"公司{index:02}" for index in range(30)]),
        timeout=10,
    )

    assert errors == []
    events = _adjust_events(caplog)
    assert len(events) == 1
    event = events[0]
    assert {
        key: event[key]
        for key in ("event", "from", "to", "cold_ratio", "window", "ceiling")
    } == {
        "event": "icp_lane_adjust",
        "from": 5,
        "to": 4,
        "cold_ratio": 0.4,
        "window": 10,
        "ceiling": 5,
    }
    # pending is the backlog that was visible when the decision was taken.
    assert isinstance(event["pending"], int) and event["pending"] >= 0
    assert event["run_id"]
    summaries = [
        json.loads(record.getMessage().split("=", 1)[1])
        for record in caplog.records
        if record.getMessage().startswith("icp_lane_summary=")
    ]
    assert summaries == [{
        "run_id": event["run_id"],
        "ceiling": 5,
        "lanes": 4,
        "adjustments": 1,
        # The window still holds the 4 cold pages of the repeating pattern.
        "cold_ratio": 0.4,
        "window": 10,
        "auth_reasons": {"initial": 0, "ttl": 12, "uses": 0, "route_change": 0, "upstream_reject": 0},
        "avoidable_ttl_expiry_ratio": 0.4,
    }]
    # The ceiling is min(ICP_CONCURRENCY, lanes in the pool).
    controller = created[0]
    assert controller.ceiling == 5
    assert controller.lanes == 4
    assert 1 <= controller.lanes <= controller.ceiling


@pytest.mark.asyncio
async def test_warm_pages_grow_lanes_back_after_a_cold_stretch(monkeypatch, caplog):
    # interval=0 keeps the debounce out of the way: the test runs in microseconds.
    _prepare(monkeypatch, concurrency=5, window=10, interval=0.0)
    created = _capture_controller(monkeypatch)
    kinds = [COLD, WARM, COLD, WARM, COLD, WARM, COLD, WARM, WARM, WARM] + [WARM] * 60
    calls = 0

    async def fetch(client, name, page, **kwargs):
        nonlocal calls
        kind = kinds[calls] if calls < len(kinds) else WARM
        calls += 1
        # Yield so workers can park on the gate: a parked worker is the
        # "no idle lane" evidence the controller needs to grow again.
        await asyncio.sleep(0)
        return {"rows": [], "pages": 1, "total": 0,
                "diagnostics": {"page_kind": kind, "auth_reason": "ttl" if kind == COLD else None}}

    monkeypatch.setattr(miit, "_fetch_page", fetch)
    caplog.set_level(logging.INFO, logger="app.miit")

    errors = await asyncio.wait_for(
        miit._collect_icp(_Repo(5), uuid4(), [f"公司{index:02}" for index in range(40)]),
        timeout=10,
    )

    assert errors == []
    assert [(event["from"], event["to"]) for event in _adjust_events(caplog)] == [(5, 4), (4, 5)]
    assert created[0].lanes == 5


@pytest.mark.asyncio
async def test_adaptive_disabled_keeps_fixed_lanes_and_full_concurrency(monkeypatch, caplog):
    _prepare(monkeypatch, concurrency=4, window=10, adaptive=False)
    created = _capture_controller(monkeypatch)
    active = 0
    peak = 0

    async def fetch(client, name, page, **kwargs):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        try:
            await asyncio.sleep(0.01)
            return {"rows": [], "pages": 1, "total": 0,
                    "diagnostics": {"page_kind": COLD}}
        finally:
            active -= 1

    monkeypatch.setattr(miit, "_fetch_page", fetch)
    caplog.set_level(logging.INFO, logger="app.miit")

    errors = await asyncio.wait_for(
        miit._collect_icp(_Repo(4), uuid4(), [f"公司{index:02}" for index in range(24)]),
        timeout=10,
    )

    assert errors == []
    # Every page was cold for three full windows: no adjustment, no log.
    assert _adjust_events(caplog) == []
    assert created[0].lanes == 4
    assert created[0].adjustments == 0
    # The running concurrency is the same as the previous fixed-lane code:
    # min(ICP_CONCURRENCY, lanes).
    assert peak == 4


@pytest.mark.asyncio
async def test_ceiling_is_the_pool_width_not_the_configured_concurrency(monkeypatch):
    # 3 egresses but ICP_CONCURRENCY=40: the pool, not the setting, is the cap.
    _prepare(monkeypatch, concurrency=40, window=10)
    created = _capture_controller(monkeypatch)

    async def fetch(client, name, page, **kwargs):
        return {"rows": [], "pages": 1, "total": 0,
                "diagnostics": {"page_kind": COLD}}

    monkeypatch.setattr(miit, "_fetch_page", fetch)

    assert await asyncio.wait_for(
        miit._collect_icp(_Repo(3), uuid4(), ["A", "B", "C", "D"]), timeout=10,
    ) == []
    assert created[0].ceiling == 3
    assert 1 <= created[0].lanes <= 3
