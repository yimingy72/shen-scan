"""Shared pagination: bounded requests, stable identities, explicit completeness."""
from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterable
from functools import wraps
from typing import Any
from weakref import WeakKeyDictionary

from app.concurrency import shared_semaphore
from app.settings import settings


class ProviderError(RuntimeError):
    retryable = True


class ProviderRateLimited(ProviderError):
    retryable = False

    def __init__(self, message: str, retry_after: str = "60") -> None:
        super().__init__(message)
        try:
            self.delay = min(900.0, max(1.0, float(retry_after)))
        except ValueError:
            self.delay = 60.0


_cooldowns: WeakKeyDictionary = WeakKeyDictionary()


class IncompletePagination(ProviderError):
    def __init__(self, message: str, rows: list[Any]) -> None:
        super().__init__(message)
        self.rows = rows


def bounded_request(function):
    """Share a source's budget across companies, pages and provider instances."""
    @wraps(function)
    async def wrapped(self, *args, **kwargs):
        async with shared_semaphore(f"provider:{self.id}", settings.provider_request_concurrency):
            loop = asyncio.get_running_loop()
            cooldowns = _cooldowns.setdefault(loop, {})
            remaining = cooldowns.get(self.id, 0) - loop.time()
            if remaining > 0:
                raise ProviderRateLimited(f"{self.label}请求频率受限，约 {max(1, int(remaining))} 秒后可重试", str(remaining))
            try:
                return await function(self, *args, **kwargs)
            except ProviderRateLimited as exc:
                cooldowns[self.id] = max(cooldowns.get(self.id, 0), loop.time() + exc.delay)
                raise
    return wrapped


def reported_total(payload: dict, *keys: str) -> int | None:
    for key in keys:
        if payload.get(key) is not None and payload[key] != "":
            try:
                total = int(payload[key])
            except (TypeError, ValueError) as exc:
                raise ProviderError(f"上游总数格式异常：{key}") from exc
            if total < 0:
                raise ProviderError(f"上游总数不能为负数：{key}")
            return total
    return None


async def all_pages(
    fetch: Callable[[int], Awaitable[tuple[list[Any], int | None]]],
    *, label: str, page_size: int, max_pages: int | None = None,
    concurrency: int | Callable[[], int] | None = None,
) -> list[Any]:
    page_size = max(1, page_size)
    def width() -> int:
        return max(1, (concurrency() if callable(concurrency) else concurrency)
                   or settings.provider_page_concurrency)
    rows: dict[tuple, Any] = {}
    positions: dict[tuple, tuple[int, int]] = {}
    pages: dict[int, list[Any]] = {}
    expected: int | None = None
    errors: dict[int, str] = {}
    inconsistent = False
    rate_limited = False
    # A non-retryable block (banned exit, WAF, login wall) must stop the rest
    # of the scheduled windows instead of hammering the same blocked source.
    blocked: str | None = None

    def merge(page: int, chunk: list[Any]) -> int:
        before = len(rows)
        for index, item in enumerate(chunk):
            external_id = getattr(item, "external_id", None)
            name = getattr(item, "name", None)
            # Provider records always have an ID or a shareholder name.
            key = ("id", external_id) if external_id else (
                ("name", name) if name else ("position", page, index)
            )
            rows[key] = item
            positions[key] = min(positions.get(key, (page, index)), (page, index))
        return len(rows) - before

    def ordered_rows():
        return [rows[key] for key in sorted(rows, key=positions.__getitem__)]

    async def load(page: int) -> tuple[int, list[Any], int | None, ProviderError | None]:
        for attempt in range(2):
            try:
                chunk, total = await fetch(page)
                return page, chunk, total, None
            except ProviderError as exc:
                if attempt or not exc.retryable:
                    return page, [], None, exc
        raise AssertionError("unreachable")

    async def read(numbers: Iterable[int]) -> None:
        nonlocal expected, inconsistent, rate_limited, blocked
        # Refill on each completion, rather than waiting for the slowest page
        # in a fixed wave. Memory and physical concurrency stay bounded.
        iterator = iter(numbers)
        tasks: set[asyncio.Task] = set()

        def fill() -> None:
            while len(tasks) < width() and not (rate_limited or blocked):
                number = next(iterator, None)
                if number is None:
                    break
                tasks.add(asyncio.create_task(load(number)))

        def accept(result) -> None:
            nonlocal expected, inconsistent, rate_limited, blocked
            page, chunk, total, error = result
            if error:
                errors[page] = str(error)
                if isinstance(error, ProviderRateLimited):
                    rate_limited = True
                elif not error.retryable:
                    blocked = blocked or str(error)
                return
            errors.pop(page, None)
            pages[page] = chunk
            merge(page, chunk)
            if total is not None:
                if expected is not None and total != expected:
                    inconsistent = True
                expected = max(expected or 0, total)

        fill()
        try:
            while tasks:
                done, tasks = await asyncio.wait(tasks, timeout=1.0, return_when=asyncio.FIRST_COMPLETED)
                for result in await asyncio.gather(*done):
                    accept(result)
                fill()
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    def fail(reason: str) -> None:
        count = f"{len(rows)}/{expected}" if expected is not None else str(len(rows))
        raise IncompletePagination(f"{label}分页结果不完整（已获取 {count} 条）：{reason}", ordered_rows())

    await read([1])
    if errors:
        fail(errors[1])
    effective_size = len(pages[1]) or page_size
    page = 2
    if expected is not None:
        while page <= max(1, (expected + effective_size - 1) // effective_size):
            last = (expected + effective_size - 1) // effective_size
            if max_pages is not None:
                last = min(last, max_pages)
                if page > last:
                    fail(f"超过显式页数限制 {max_pages}")
            await read(range(page, last + 1))
            if rate_limited:
                fail("来源限流冷却，未读取的分页需要稍后重查")
            if blocked:
                fail(f"来源拒绝继续读取（{blocked}），剩余分页需要换出口或换时间重查")
            page = last + 1
        # A changing total must never be disguised by slicing the accumulated rows.
        if inconsistent:
            fail("不同分页返回的总数不一致")
        if errors:
            fail("；".join(f"第 {p} 页：{error}" for p, error in errors.items()))
        if len(rows) < expected:
            # One bounded recovery pass merges overlapping page snapshots.
            await read(range(1, page))
            if inconsistent or errors or len(rows) != expected:
                fail("分页重叠、缺页或总数变化，补全后仍未对齐")
        if len(rows) != expected:
            fail("唯一记录数与上游总数不一致")
        return ordered_rows()

    # With no authoritative total, only a terminal short/empty page can end
    # traversal. Judge "short" by the page width the source actually served,
    # never by the requested page_size: a source that caps pages below our
    # request would otherwise look complete after page 1 and truncate silently.
    # A repeated full page is an anomaly, never a success signal.
    def served_width() -> int:
        widths = [len(chunk) for chunk in pages.values()]
        return min(page_size, max(widths)) if widths else page_size

    while pages[page - 1] and len(pages[page - 1]) >= served_width():
        if max_pages is not None and page > max_pages:
            fail(f"超过显式页数限制 {max_pages}")
        before = len(rows)
        await read([page])
        if errors:
            fail(errors[page])
        if expected is not None:
            fail("分页过程中才返回总数，需要重新核验")
        if pages[page] and len(rows) == before:
            fail("分页重复且没有新增记录")
        page += 1
    return ordered_rows()
