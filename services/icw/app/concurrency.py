"""Bounded workers whose failures and cancellation cannot strand a queue."""
from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import TypeVar
from weakref import WeakKeyDictionary

T = TypeVar("T")
_semaphores: WeakKeyDictionary = WeakKeyDictionary()


async def sleep_or_stop(stop: asyncio.Event, seconds: float) -> bool:
    """Sleep, but wake up as soon as ``stop`` is set.

    Returns True when the caller should stop: either the event was already
    set or it became set during the sleep. Long backoff/poll sleeps must not
    delay a graceful shutdown by their full duration.
    """
    if stop.is_set():
        return True
    if seconds <= 0:
        return False
    try:
        await asyncio.wait_for(stop.wait(), timeout=seconds)
    except TimeoutError:
        return stop.is_set()
    return True


def shared_semaphore(name: str, concurrency: int) -> asyncio.Semaphore:
    """One budget per process/event loop, including simultaneous runs."""
    budgets = _semaphores.setdefault(asyncio.get_running_loop(), {})
    key = (name, concurrency)
    if key not in budgets:
        budgets[key] = asyncio.Semaphore(concurrency)
    return budgets[key]


async def gather_cancel_on_error(*awaitables):
    tasks = [asyncio.create_task(item) for item in awaitables]
    try:
        return await asyncio.gather(*tasks)
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def supervise(producer: Awaitable[None], workers: list[Awaitable[None]]) -> None:
    """Run a producer/drainer and workers as one lifetime; propagate failures."""
    tasks = [asyncio.create_task(worker) for worker in workers]
    driver = asyncio.create_task(producer)
    try:
        pending = {*tasks, driver}
        while pending:
            done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
            if driver in done:
                return
    finally:
        for task in [driver, *tasks]:
            if not task.done():
                task.cancel()
        await asyncio.gather(driver, *tasks, return_exceptions=True)


async def drain_queue(
    queue: asyncio.Queue[T], process: Callable[[T], Awaitable[None]], concurrency: int | Callable[[], int],
) -> None:
    if callable(concurrency):
        # A frontier is sealed before draining. Refill with current capacity;
        # shrinking stops admissions without cancelling in-flight companies.
        tasks: set[asyncio.Task] = set()

        async def run(item):
            try:
                await process(item)
            finally:
                queue.task_done()

        try:
            while not queue.empty() or tasks:
                while not queue.empty() and len(tasks) < max(1, concurrency()):
                    tasks.add(asyncio.create_task(run(queue.get_nowait())))
                done, tasks = await asyncio.wait(tasks, timeout=1.0, return_when=asyncio.FIRST_COMPLETED)
                results = await asyncio.gather(*done, return_exceptions=True)
                for result in results:
                    if isinstance(result, BaseException):
                        raise result
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        return

    async def worker() -> None:
        while True:
            item = await queue.get()
            try:
                await process(item)
            finally:
                queue.task_done()

    await supervise(queue.join(), [worker() for _ in range(max(1, concurrency))])
