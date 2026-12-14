import asyncio
import os
import signal
import time
from uuid import uuid4

import pytest

from app import worker
from app.collector import RunSpec


@pytest.mark.asyncio
@pytest.mark.parametrize("warnings, incomplete, expected", [
    (["source timeout"], False, "succeeded"),
    (["more pages remain"], True, "partial"),
])
async def test_worker_distinguishes_optional_source_failure_from_confirmed_gaps(monkeypatch, warnings, incomplete, expected):
    class Repo:
        claimed = False
        finished = []

        async def claim_subdomain_run(self):
            if self.claimed:
                raise asyncio.CancelledError()
            self.claimed = True
            return {"id": uuid4(), "lease_id": uuid4(), "domains": ["example.com"], "options": {}}

        async def subdomain_result_count(self, run_id):
            return 10

        async def finish_subdomain_run(self, run_id, status, *args, **kwargs):
            self.finished.append(status)

    async def collect(*args, **kwargs):
        from app.subdomain_engine.pipeline import CollectionWarnings
        result = CollectionWarnings()
        result.extend(warnings)
        result.incomplete = incomplete
        return result

    monkeypatch.setattr(worker, "collect_subdomains", collect)
    repo = Repo()
    with pytest.raises(asyncio.CancelledError):
        await worker.subdomain_worker_loop(repo)
    assert repo.finished == [expected]


@pytest.mark.asyncio
async def test_workers_do_not_serialize_independent_enterprise_searches(monkeypatch):
    from proxy_helpers import proxy_config

    entered = set()
    both_started = asyncio.Event()
    all_finished = asyncio.Event()
    class Repo:
        pending = [uuid4(), uuid4()]
        finished = 0
        async def claim_run(self, *args):
            if not self.pending:
                return None
            return dict(id=self.pending.pop(), keyword='测试企业', providers=['tianyancha'],
                        depth=1, holding_percent=100, fields=['partner'], lease_id=uuid4())
        async def get_runtime_config(self):
            return proxy_config()
        async def finish(self, *args, **kwargs):
            self.finished += 1
            if self.finished == 2:
                all_finished.set()
    async def collect(repo, providers, spec):
        entered.add(spec.id)
        if len(entered) == 2:
            both_started.set()
        await asyncio.wait_for(both_started.wait(), 1)
        return []
    monkeypatch.setattr(worker, 'collect_run', collect)
    monkeypatch.setattr(worker, 'build_providers', lambda *args: [object()])
    repo = Repo()
    tasks = [asyncio.create_task(worker.worker_loop(repo)) for _ in range(2)]
    try:
        await asyncio.wait_for(all_finished.wait(), 2)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    assert len(entered) == 2


async def wait_until(predicate, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() > deadline:
            raise AssertionError("condition was not reached in time")
        await asyncio.sleep(0.01)


@pytest.mark.asyncio
async def test_sigterm_stops_claiming_then_returns_the_lease_and_exits(monkeypatch):
    """P0-3: a deploy used to SIGKILL the worker and lose every in-flight run."""
    run_id, lease_id = uuid4(), uuid4()
    released: list[tuple[str, object, object]] = []
    closed: list[bool] = []
    started = asyncio.Event()
    step_calls: list[float] = []

    class FakePool:
        async def close(self):
            closed.append(True)

    class FakeRepo:
        def __init__(self, pool, migration_dir):
            self.pool = pool

        async def migrate(self):
            return None

        async def release_run(self, rid, lid):
            released.append(("collection", rid, lid))
            return True

        async def release_subdomain_run(self, rid, lid):
            released.append(("subdomain", rid, lid))
            return True

    async def fake_wait_for_db():
        return FakePool()

    async def stalled_step(repo, stop, leases):
        # An in-flight run that ignores the stop request: shutdown has to wait
        # for its timeout, then cancel it and hand the lease back.
        step_calls.append(asyncio.get_running_loop().time())
        leases.add(worker.COLLECTION, run_id, lease_id)
        started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(worker, "wait_for_db", fake_wait_for_db)
    monkeypatch.setattr(worker, "Repository", FakeRepo)
    monkeypatch.setattr(worker, "configure_investment_budget", lambda pool: None)
    monkeypatch.setattr(
        worker, "_loop_tasks",
        lambda repo, stop, leases: [("stalled", lambda event: stalled_step(repo, event, leases))],
    )
    monkeypatch.setattr(worker.settings, "worker_shutdown_timeout_seconds", 0.4)

    # Safety net: if the loop handler were not installed, the default SIGTERM
    # action would kill the test runner instead of failing this test.
    previous = signal.signal(signal.SIGTERM, lambda *_: None)
    task = asyncio.create_task(worker.run_worker())
    try:
        await asyncio.wait_for(started.wait(), 5)
        began = time.monotonic()
        os.kill(os.getpid(), signal.SIGTERM)
        await asyncio.wait_for(task, 10)
        elapsed = time.monotonic() - began
    finally:
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        signal.signal(signal.SIGTERM, previous)

    assert 0.35 <= elapsed < 5, elapsed
    assert released == [("collection", run_id, lease_id)]
    assert closed == [True]
    # Stop claiming: the loop body ran exactly once before shutdown.
    assert len(step_calls) == 1
    # Nothing of ours survives the shutdown (no dangling heartbeat/loop tasks).
    assert [t for t in asyncio.all_tasks() if t is not asyncio.current_task()] == []


@pytest.mark.asyncio
async def test_crashed_loop_is_restarted_instead_of_killing_the_process(monkeypatch):
    calls: list[int] = []
    monkeypatch.setattr(worker.settings, "worker_loop_restart_seconds", 0.01)
    monkeypatch.setattr(worker.settings, "worker_loop_max_failures", 10)

    async def flaky(stop):
        calls.append(1)
        if len(calls) < 3:
            raise RuntimeError("database hiccup")
        await stop.wait()

    stop = asyncio.Event()
    task = asyncio.create_task(worker._supervise("flaky", flaky, stop))
    try:
        await wait_until(lambda: len(calls) >= 3)
        assert not task.done()
        stopped = asyncio.Event()

        async def request_stop():
            stop.set()
            stopped.set()

        await request_stop()
        await asyncio.wait_for(task, 2)
    finally:
        stop.set()
        await asyncio.gather(task, return_exceptions=True)
    assert len(calls) == 3


@pytest.mark.asyncio
async def test_loop_gives_up_only_after_the_consecutive_failure_limit(monkeypatch):
    calls: list[int] = []
    monkeypatch.setattr(worker.settings, "worker_loop_restart_seconds", 0.01)
    monkeypatch.setattr(worker.settings, "worker_loop_max_failures", 3)

    async def broken(stop):
        calls.append(1)
        raise RuntimeError("database offline")

    with pytest.raises(RuntimeError, match="database offline"):
        await worker._supervise("broken", broken, asyncio.Event())
    assert len(calls) == 3


@pytest.mark.asyncio
async def test_cancelled_run_stops_its_keepalive_before_the_lease_is_released(monkeypatch):
    touches: list[float] = []

    class Repo:
        async def touch_run(self, run_id, lease_id=None):
            touches.append(asyncio.get_running_loop().time())

    async def collect(repo, providers, spec):
        await asyncio.Event().wait()

    monkeypatch.setattr(worker, "collect_run", collect)
    spec = RunSpec(
        id=uuid4(), keyword="测试企业", depth=1, holding_percent=100,
        fields=["partner"], providers=["tianyancha"], lease_id=uuid4(),
    )
    name = f"keepalive:{spec.id}"
    task = asyncio.create_task(worker._collect_run_with_heartbeat(Repo(), spec, []))
    try:
        await wait_until(lambda: any(item.get_name() == name for item in asyncio.all_tasks()))
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    # The heartbeat is cancelled and awaited, so it cannot touch the lease
    # after the run is handed back to the queue.
    assert [item for item in asyncio.all_tasks() if item.get_name() == name] == []
    assert touches == []


@pytest.mark.asyncio
async def test_lease_registry_hands_back_only_unfinished_work():
    calls: list[tuple[str, object, object]] = []

    class Repo:
        async def release_run(self, run_id, lease_id):
            calls.append(("run", run_id, lease_id))
            return True

        async def release_subdomain_run(self, run_id, lease_id):
            calls.append(("subdomain", run_id, lease_id))
            return True

    leases = worker.LeaseRegistry()
    collection_run, collection_lease = uuid4(), uuid4()
    subdomain_run, subdomain_lease = uuid4(), uuid4()
    leases.add(worker.COLLECTION, collection_run, collection_lease)
    leases.add(worker.SUBDOMAIN, subdomain_run, subdomain_lease)
    # A finished run is dropped when it completes, not when the process exits.
    leases.discard(worker.SUBDOMAIN, subdomain_run)

    assert await leases.release_all(Repo()) == 1
    assert calls == [("run", collection_run, collection_lease)]
    assert len(leases) == 0


@pytest.mark.asyncio
async def test_loop_factory_covers_every_configured_worker(monkeypatch):
    monkeypatch.setattr(worker.settings, "worker_concurrency", 2)
    monkeypatch.setattr(worker.settings, "subdomain_worker_concurrency", 3)
    specs = worker._loop_tasks(object(), asyncio.Event(), worker.LeaseRegistry())
    assert [name for name, _ in specs] == [
        "recover", "collection-0", "collection-1",
        "subdomain-0", "subdomain-1", "subdomain-2", "proxy-pool",
    ]
    assert all(callable(step) for _, step in specs)
