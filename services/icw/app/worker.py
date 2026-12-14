from __future__ import annotations

import asyncio
import logging
import signal
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any
from uuid import UUID

import asyncpg

from app.collector import RunSpec, collect_run, format_run_error
from app.concurrency import sleep_or_stop
from app.hunter_proxy_pool import AUTO_TICK_SECONDS, proxy_pool_tick
from app.miit import collect_icp
from app.providers.names import normalize_providers
from app.providers.registry import build_providers
from app.providers.tianyancha import configure_investment_budget
from app.repository import LeaseLost, Repository, create_pool
from app.proxy_pool import require_proxy_urls
from app.settings import settings
from app.subdomains import collect_subdomains
from app.scan_telemetry import incomplete_warnings

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

COLLECTION = "collection"
SUBDOMAIN = "subdomain"
SHUTDOWN_SIGNALS = (signal.SIGTERM, signal.SIGINT)


def _signal_name(sig: int) -> str:
    try:
        return signal.Signals(sig).name
    except ValueError:
        return str(sig)


class LeaseRegistry:
    """Leases this process still owns, so shutdown can hand them back.

    A lease is registered when a run is claimed and dropped once the run is
    finished or lost. A run interrupted by shutdown keeps its entry on purpose:
    whatever is left here at exit must return to the queue instead of waiting
    for the 120 s lease expiry.
    """

    def __init__(self) -> None:
        self._leases: dict[tuple[str, UUID], UUID] = {}

    def add(self, kind: str, run_id: UUID, lease_id: UUID) -> None:
        self._leases[(kind, run_id)] = lease_id

    def discard(self, kind: str, run_id: UUID) -> None:
        self._leases.pop((kind, run_id), None)

    def snapshot(self) -> list[tuple[str, UUID, UUID]]:
        return [
            (kind, run_id, lease_id)
            for (kind, run_id), lease_id in self._leases.items()
        ]

    def __len__(self) -> int:
        return len(self._leases)

    async def release_all(self, repo: Repository) -> int:
        released = 0
        for kind, run_id, lease_id in self.snapshot():
            try:
                if kind == COLLECTION:
                    handed_back = await repo.release_run(run_id, lease_id)
                else:
                    handed_back = await repo.release_subdomain_run(run_id, lease_id)
            except Exception:  # shutdown must keep going
                log.warning("释放 %s 任务 %s 的租约失败", kind, run_id, exc_info=True)
                continue
            self.discard(kind, run_id)
            if handed_back:
                released += 1
            else:
                log.info("%s 任务 %s 已不再持有该租约，跳过释放", kind, run_id)
        return released


def _request_stop(stop: asyncio.Event, sig: int) -> None:
    if not stop.is_set():
        log.warning(
            "收到 %s：停止领取新任务，等待在途任务结束（最多 %s 秒）",
            _signal_name(sig), settings.worker_shutdown_timeout_seconds,
        )
    stop.set()


def install_shutdown_handlers(stop: asyncio.Event) -> dict[int, Any]:
    """Turn SIGTERM/SIGINT into a cooperative stop request.

    Returns the handlers that were installed before this call so the process
    can put them back on the way out (mostly so tests do not leak state).
    """
    loop = asyncio.get_running_loop()

    def request(sig: int) -> None:
        _request_stop(stop, sig)

    previous: dict[int, Any] = {}
    for sig in SHUTDOWN_SIGNALS:
        try:
            previous[sig] = signal.getsignal(sig)
            loop.add_signal_handler(sig, request, sig)
        except (NotImplementedError, RuntimeError, ValueError):
            # Windows and non-main threads cannot use loop.add_signal_handler.
            try:
                signal.signal(sig, lambda received, _frame: loop.call_soon_threadsafe(
                    request, int(received)
                ))
            except (OSError, RuntimeError, ValueError):
                log.warning("无法注册 %s 处理函数，退出只能依赖强制终止", _signal_name(sig))
    return previous


def restore_shutdown_handlers(previous: dict[int, Any]) -> None:
    loop = asyncio.get_running_loop()
    for sig, handler in previous.items():
        try:
            loop.remove_signal_handler(sig)
        except (NotImplementedError, RuntimeError, ValueError):
            pass
        try:
            signal.signal(sig, handler if handler is not None else signal.SIG_DFL)
        except (OSError, RuntimeError, ValueError, TypeError):
            log.warning("恢复 %s 处理函数失败", _signal_name(sig))


async def _collect_run_with_heartbeat(
    repo: Repository, spec: RunSpec, providers: list,
    *, icp_names: list[str] | None = None,
) -> list[str]:
    """Keep a run lease alive across provider discovery and ICP collection.

    ICP already has a scoped keepalive, but provider pagination can also take
    longer than the lease window. Without this outer heartbeat the recoverer
    can requeue a still-active run after 120 seconds, causing a second worker
    to duplicate the query and the original worker to finish with ``LeaseLost``.
    """
    interval = max(5.0, min(30.0, settings.worker_lease_seconds / 3))

    async def keepalive() -> None:
        while True:
            await asyncio.sleep(interval)
            await repo.touch_run(spec.id, lease_id=spec.lease_id)

    async def collect():
        if icp_names is None:
            return await collect_run(repo, providers, spec)
        result = await collect_icp(repo,spec.id,icp_names,force_live=True)
        counts = (await repo.icp_companies(spec.id,'all',1,0))['counts']
        await repo.heartbeat(spec.id,counts['all_count']-counts['pending_count'],counts['all_count'],lease_id=spec.lease_id)
        if counts['pending_count'] and not result:
            result.append('ICP备案：仍有主体待补查，详情见主体列表')
        return result

    collect_task = asyncio.create_task(collect(), name=f"collect:{spec.id}")
    heartbeat_task = asyncio.create_task(keepalive(), name=f"keepalive:{spec.id}")
    try:
        done, _ = await asyncio.wait(
            {collect_task, heartbeat_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        if heartbeat_task in done:
            error = heartbeat_task.exception()
            if error is not None:
                raise error
            raise RuntimeError("worker 心跳任务意外结束")
        return collect_task.result()
    finally:
        # Cancelling here is what keeps the lease clean on shutdown: no
        # keepalive survives the run, so the next process sees either a
        # released lease or an expired one, never a heartbeat from a dead task.
        for task in (collect_task, heartbeat_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(collect_task, heartbeat_task, return_exceptions=True)


async def _handle_run(repo: Repository, run: asyncpg.Record, leases: LeaseRegistry) -> None:
    run_id = run["id"]
    lease_id = run["lease_id"]
    provider_ids = normalize_providers(run["providers"] if "providers" in run.keys() and run["providers"] else [run["provider"]])
    spec = RunSpec(
        id=run["id"], keyword=run["keyword"], depth=run["depth"],
        holding_percent=float(run["holding_percent"]), fields=run["fields"],
        providers=provider_ids, lease_id=run["lease_id"],
    )
    leases.add(COLLECTION, run_id, lease_id)
    cancelled = False
    providers: list = []
    try:
        config = await repo.get_runtime_config()
        require_proxy_urls(config)
        if run.get('icp_retry_names') is not None:
            errors = await _collect_run_with_heartbeat(repo,spec,[],icp_names=list(run['icp_retry_names']))
            await _check_collection_complete(repo, spec.id, errors)
            await repo.finish(spec.id,'partial' if errors else 'succeeded',format_run_error(errors),lease_id=spec.lease_id)
            return
        providers = build_providers(provider_ids, config, getattr(repo, "get_proxy_runtime_config", None))
        errors: list[str] = []
        errors.extend(await _collect_run_with_heartbeat(repo, spec, providers))
        await _check_collection_complete(repo, spec.id, errors)
        status = "partial" if errors else "succeeded"
        await repo.finish(spec.id, status, format_run_error(errors), lease_id=spec.lease_id)
    except asyncio.CancelledError:
        # Keep the lease registered: shutdown hands it back to the queue so the
        # next worker starts immediately instead of waiting for the expiry.
        cancelled = True
        raise
    except LeaseLost:
        log.warning("lost lease for collection run %s", spec.id)
    except Exception as exc:  # noqa: BLE001 - persist worker failure per run
        log.exception("collection run %s failed", spec.id)
        try:
            status = "partial" if await repo.has_results(spec.id) else "failed"
            await repo.finish(spec.id, status, format_run_error([str(exc)]), lease_id=spec.lease_id)
        except LeaseLost:
            log.warning("lost lease while finishing collection run %s", spec.id)
    finally:
        for provider in providers:
            close = getattr(provider, "close", None)
            if close:
                await close()
        if not cancelled:
            leases.discard(COLLECTION, run_id)


async def _check_collection_complete(repo, run_id, errors):
    check = getattr(repo, "scan_incomplete_count", None)
    if check is not None:
        incomplete = await check(run_id)
        if incomplete and not errors:
            errors.append(f"仍有 {incomplete} 项未通过结构化完整性核验，详情见主体和阶段进度")


async def worker_step(repo: Repository, stop: asyncio.Event, leases: LeaseRegistry) -> None:
    if stop.is_set():
        return
    run = await repo.claim_run(settings.worker_lease_seconds)
    if not run:
        await sleep_or_stop(stop, settings.worker_poll_seconds)
        return
    await _handle_run(repo, run, leases)


async def worker_loop(repo: Repository, stop: asyncio.Event | None = None, leases: LeaseRegistry | None = None) -> None:
    stop = stop if stop is not None else asyncio.Event()
    registry = leases if leases is not None else LeaseRegistry()
    while not stop.is_set():
        await worker_step(repo, stop, registry)


async def _handle_subdomain_run(repo: Repository, run: asyncpg.Record, leases: LeaseRegistry) -> None:
    run_id = run["id"]
    lease_id = run["lease_id"]
    leases.add(SUBDOMAIN, run_id, lease_id)
    cancelled = False
    try:
        warnings = await collect_subdomains(
            repo,
            run_id,
            list(run["domains"] or []),
            dict(run["options"] or {}),
            lease_id=lease_id,
        )
        discovered = await repo.subdomain_result_count(run_id)
        # Typed engine coverage and persisted source status both gate completion.
        incomplete = bool(warnings.incomplete) if hasattr(warnings, "incomplete") else bool(incomplete_warnings(warnings))
        if hasattr(repo, "subdomain_run_incomplete"):
            incomplete = incomplete or await repo.subdomain_run_incomplete(run_id)
        status = "partial" if incomplete else "succeeded"
        await repo.finish_subdomain_run(
            run_id, status, warnings, None,
            lease_id=lease_id,
        )
    except asyncio.CancelledError:
        cancelled = True
        raise
    except LeaseLost:
        log.warning("lost lease for subdomain run %s", run_id)
    except Exception as exc:  # noqa: BLE001 - persist failure for UI/history
        log.exception("subdomain run %s failed", run_id)
        try:
            discovered = await repo.subdomain_result_count(run_id)
            await repo.finish_subdomain_run(
                run_id, "partial" if discovered else "failed", [], str(exc), lease_id=lease_id
            )
        except LeaseLost:
            log.warning("lost lease while finishing subdomain run %s", run_id)
    finally:
        if not cancelled:
            leases.discard(SUBDOMAIN, run_id)


async def subdomain_step(repo: Repository, stop: asyncio.Event, leases: LeaseRegistry) -> None:
    if stop.is_set():
        return
    run = await repo.claim_subdomain_run()
    if not run:
        await sleep_or_stop(stop, settings.worker_poll_seconds)
        return
    await _handle_subdomain_run(repo, run, leases)


async def subdomain_worker_loop(
    repo: Repository, stop: asyncio.Event | None = None, leases: LeaseRegistry | None = None,
) -> None:
    stop = stop if stop is not None else asyncio.Event()
    registry = leases if leases is not None else LeaseRegistry()
    while not stop.is_set():
        await subdomain_step(repo, stop, registry)


async def recover_step(repo: Repository, stop: asyncio.Event) -> None:
    await repo.recover_stale(settings.worker_lease_seconds)
    await sleep_or_stop(stop, max(5.0, settings.worker_lease_seconds / 2))


async def recover_loop(repo: Repository, stop: asyncio.Event | None = None) -> None:
    stop = stop if stop is not None else asyncio.Event()
    while not stop.is_set():
        await recover_step(repo, stop)


async def proxy_pool_step(repo: Repository, stop: asyncio.Event) -> None:
    from app.proxy_sources.service import ProxySourceService
    await ProxySourceService(repo).tick()
    await proxy_pool_tick(repo, fetch_hunter=False)
    await sleep_or_stop(stop, AUTO_TICK_SECONDS)


async def _supervise(
    name: str,
    step: Callable[[asyncio.Event], Awaitable[None]],
    stop: asyncio.Event,
) -> None:
    """Run one background loop, restarting it after a crash.

    A database blip inside ``claim_run``/``recover_stale`` used to kill the
    whole process and requeue every in-flight run. Now the loop backs off and
    resumes; only ``worker_loop_max_failures`` consecutive crashes are fatal.
    """
    max_failures = max(1, settings.worker_loop_max_failures)
    failures = 0
    while not stop.is_set():
        try:
            await step(stop)
            failures = 0
        except asyncio.CancelledError:
            raise
        except Exception:  # restart instead of taking the process down
            failures += 1
            log.exception(
                "后台循环 %s 连续异常 %s/%s 次", name, failures, max_failures
            )
            if failures >= max_failures:
                log.error("后台循环 %s 连续异常 %s 次，worker 将退出", name, failures)
                raise
            delay = min(30.0, max(0.1, settings.worker_loop_restart_seconds) * failures)
            await sleep_or_stop(stop, delay)


def _loop_tasks(repo: Repository, stop: asyncio.Event, leases: LeaseRegistry) -> list[tuple[str, Callable[[asyncio.Event], Awaitable[None]]]]:
    return [
        ("recover", lambda event: recover_step(repo, event)),
        *(
            (f"collection-{index}", lambda event: worker_step(repo, event, leases))
            for index in range(max(1, settings.worker_concurrency))
        ),
        *(
            (f"subdomain-{index}", lambda event: subdomain_step(repo, event, leases))
            for index in range(max(1, settings.subdomain_worker_concurrency))
        ),
        ("proxy-pool", lambda event: proxy_pool_step(repo, event)),
    ]


async def run_worker() -> None:
    pool = await wait_for_db()
    repo = Repository(pool, Path(__file__).parent.parent / "migrations")
    await repo.migrate()
    configure_investment_budget(pool)
    stop = asyncio.Event()
    leases = LeaseRegistry()
    previous_handlers = install_shutdown_handlers(stop)
    specs = _loop_tasks(repo, stop, leases)
    tasks = [
        asyncio.create_task(_supervise(name, step, stop), name=f"loop:{name}")
        for name, step in specs
    ]
    stop_wait = asyncio.create_task(stop.wait())
    failure: BaseException | None = None
    try:
        done, _ = await asyncio.wait({*tasks, stop_wait}, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            if task is stop_wait:
                continue
            if task.cancelled():
                failure = failure or asyncio.CancelledError(f"{task.get_name()} 被取消")
                continue
            error = task.exception()
            if error is not None:
                failure = failure or error
        if failure is not None and not stop.is_set():
            log.error("后台循环连续失败，worker 准备退出：%s", failure)
    finally:
        stop.set()
        _, pending = await asyncio.wait(
            tasks, timeout=max(0.0, settings.worker_shutdown_timeout_seconds)
        )
        if pending:
            log.warning(
                "%s 个在途任务未在 %s 秒内结束，取消后释放租约",
                len(pending), settings.worker_shutdown_timeout_seconds,
            )
        for task in pending:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.gather(stop_wait, return_exceptions=True)
        try:
            released = await leases.release_all(repo)
            if released:
                log.warning("退出前已把 %s 个在途任务放回队列", released)
        except Exception:  # shutdown must still close the pool
            log.exception("退出前释放租约失败")
        finally:
            configure_investment_budget(None)
            try:
                await pool.close()
            except Exception:  # exit regardless
                log.exception("关闭数据库连接池失败")
            restore_shutdown_handlers(previous_handlers)
    if failure is not None:
        raise failure


async def wait_for_db() -> asyncpg.Pool:
    for attempt in range(30):
        try:
            return await create_pool(settings.database_url, min_size=settings.database_pool_min_size, max_size=settings.database_pool_max_size)
        except OSError:
            if attempt == 29:
                raise
            await asyncio.sleep(1)
    raise AssertionError("unreachable")


if __name__ == "__main__":
    asyncio.run(run_worker())
