"""Fixed API adapters. Each yield is one page, not one whole source.

Protocols are based on the audited upstream documentation/samples. No OFA
code, remote plugin loading, CAPTCHA bypass, or credential discovery is used.
"""
from __future__ import annotations

import asyncio
import base64
import io
import json
import re
import zipfile
from collections import deque
from urllib.parse import urljoin, urlsplit

import httpx

from app.pinned_http import sni_extensions
from .base import BaseSubdomainCollector, CandidateBatch, SourceFailure, SourceTestResult
from .dns import system_resolver


def candidate(value, root):
    from app.subdomains import _candidate
    return _candidate(str(value), root)


def names_from(value, root) -> set[str]:
    from app.subdomains import _hosts_from_text
    if isinstance(value, str):
        return _hosts_from_text(value, root)
    if isinstance(value, list):
        return set().union(*(names_from(v, root) for v in value)) if value else set()
    if isinstance(value, dict):
        return names_from(list(value.values()), root)
    return set()


def payload(response: httpx.Response):
    try:
        data = response.json()
    except (ValueError, UnicodeError):
        raise SourceFailure("INVALID_RESPONSE", "来源返回非预期 JSON 或验证页面") from None
    if not isinstance(data, (dict, list)):
        raise SourceFailure("INVALID_RESPONSE", "来源返回结构异常")
    if isinstance(data, dict):
        if data.get("error") or data.get("success") is False or data.get("status") in {"error", "failed"}:
            raise SourceFailure("BUSINESS_ERROR", "来源返回业务错误，检查账户权限或额度")
        status = str(data.get("status", ""))
        if status.isdigit() and int(status) >= 400:
            raise SourceFailure("BUSINESS_ERROR", "来源返回业务鉴权或服务错误")
        code = data.get("response_code", data.get("code"))
        if code is not None and str(code) not in {"0", "1", "200", "60000", "OK", "ok", "NOERROR"}:
            raise SourceFailure("BUSINESS_ERROR", "来源业务状态失败，检查账户权限或额度")
    return data


def require_records(data, key: str):
    records = data.get(key) if isinstance(data, dict) else None
    if not isinstance(records, list):
        raise SourceFailure("INVALID_RESPONSE", "来源缺少预期记录数组")
    return records


def ndjson(response):
    try:
        return [json.loads(line) for line in response.text.splitlines() if line.strip()]
    except ValueError:
        raise SourceFailure("INVALID_RESPONSE", "来源返回非预期 NDJSON") from None


def checked_html(response):
    text = response.text
    if re.search(r"captcha|cf-chl-|just a moment|verify you are human|验证码|人机验证", text, re.I):
        raise SourceFailure("CHALLENGE", "来源返回验证页面，未绕过验证")
    return text


# Every key adapter has both a real data endpoint and a cheap account endpoint
# where upstream offers one. Sources without a proven free account endpoint
# require explicit quota permission before a one-record diagnostic search.
KEY_APIS = {
    "quake": ("https://quake.360.net/api/v3/search/quake_service", "https://quake.360.net/api/v3/user/info", "X-QuakeToken"),
    "zoomeye": ("https://api.zoomeye.ai/v2/search", "https://api.zoomeye.ai/v2/userinfo", "API-KEY"),
    "shodan": ("https://api.shodan.io/dns/domain/{root}", "https://api.shodan.io/api-info", ""),
    "censys": ("https://api.platform.censys.io/v3/global/search", "", "Authorization"),
    "securitytrails": ("https://api.securitytrails.com/v1/domain/{root}/subdomains", "https://api.securitytrails.com/v1/ping", "APIKEY"),
    "virustotal": ("https://www.virustotal.com/api/v3/domains/{root}/subdomains", "https://www.virustotal.com/api/v3/users/{key}", "x-apikey"),
    "chaos": ("https://dns.projectdiscovery.io/dns/{root}/subdomains", "", "Authorization"),
    "fullhunt": ("https://fullhunt.io/api/v1/domain/{root}/subdomains", "https://fullhunt.io/api/v1/auth/status", "X-API-KEY"),
    "github": ("https://api.github.com/search/code", "https://api.github.com/rate_limit", "Authorization"),
    "cloudflare": ("https://api.cloudflare.com/client/v4/zones/{zone}/dns_records", "https://api.cloudflare.com/client/v4/user/tokens/verify", "Authorization"),
    "netlas": ("https://app.netlas.io/api/domains/", "https://app.netlas.io/api/users/current/", "Authorization"),
    "leakix": ("https://leakix.net/api/subdomains/{root}", "", "api-key"),
    "bevigil": ("https://osint.bevigil.com/api/{root}/subdomains/", "", "X-Access-Token"),
    "otx": ("https://otx.alienvault.com/api/v1/indicators/domain/{root}/passive_dns", "https://otx.alienvault.com/api/v1/user/me", "X-OTX-API-KEY"),
    "dnsdumpster": ("https://api.dnsdumpster.com/domain/{root}", "", "X-API-Key"),
    "threatbook": ("https://api.threatbook.cn/v3/domain/sub_domains", "", ""),
    "chinaz": ("https://openapi.chinaz.net/v1/1007/subdomain", "", "APIKey"),
    "dnsdb": ("https://api.dnsdb.info/dnsdb/v2/lookup/rrset/name/*.{root}", "https://api.dnsdb.info/dnsdb/v2/rate_limit", "X-API-Key"),
    "circl": ("https://www.circl.lu/pdns/query/{root}", "", ""),
    "binaryedge": ("https://api.binaryedge.io/v2/query/domains/subdomain/{root}", "https://api.binaryedge.io/v2/user/subscription", "X-Key"),
}


def key_auth(sid, values):
    key = values.get("api_key") or values.get("token") or ""
    header = KEY_APIS[sid][2]
    headers, params, extra = {}, {}, {}
    if header and key:
        headers[header] = "Bearer " + key if sid in {"censys", "github", "cloudflare", "netlas"} else key
    if sid == "shodan":
        params["key"] = key
    if sid == "threatbook":
        params["apikey"] = key
    if sid == "circl":
        extra["auth"] = httpx.BasicAuth(values["username"], values["password"])
    headers["Accept"] = "application/json"
    if sid in {"dnsdb", "circl"}:
        headers["Accept"] = "application/x-ndjson"
    if sid == "censys" and values.get("organization_id"):
        headers["X-Organization-ID"] = values["organization_id"]
    return headers, params, extra


class HTTPCollector(BaseSubdomainCollector):
    def __init__(self, spec):
        self.spec = spec

    async def collect(self, ctx, root):
        if self.spec.availability == "retired":
            raise SourceFailure("SOURCE_RETIRED", "历史来源已退役")
        if self.spec.auth_mode == "required" and any(
            f["required"] and not ctx.credentials.get(f["name"]) for f in self.spec.credential_fields
        ):
            return  # mandatory no-key/no-network rule, also enforced by service
        sid = self.spec.id
        if sid in {"fofa", "hunter"}:
            async for batch in self._mapping(ctx, root):
                yield batch
        elif sid == "virustotal":
            async for batch in self._virustotal(ctx, root):
                yield batch
        elif sid in KEY_APIS:
            async for batch in self._key_pages(ctx, root):
                yield batch
        else:
            async for batch in self._public_pages(ctx, root):
                yield batch

    async def _mapping(self, ctx, root):
        sid, creds = self.spec.id, ctx.credentials
        page, fetched = 1, 0
        while True:
            if sid == "fofa":
                response = await ctx.get("https://fofa.info/api/v1/search/all", params={
                    "key": creds["api_key"], "email": creds.get("email", ""),
                    "qbase64": base64.b64encode(f'domain="{root}"'.encode()).decode(),
                    "page": page, "size": 1000, "fields": "host", "full": "true",
                })
                data = payload(response)
                records = require_records(data, "results")
                total, size = int(data.get("size") or 0), 1000
            else:
                from app.hunter import (hunter_search, hunter_balance, hunter_key_scope,
                                        available_hunter_points, HunterError, HunterQuotaError)
                # ctx has get(); all Hunter internal requests therefore share
                # this source budget and use the strict cn_pool transport.
                try:
                    repo, scope = ctx.repo, hunter_key_scope(creds["api_key"])
                    if repo is not None:
                        if await repo.hunter_budget_remaining(scope) is None:
                            checkpoint = await repo.hunter_budget_checkpoint(scope)
                            points = await hunter_balance(ctx, key=creds["api_key"])
                            available = available_hunter_points(points)
                            if available is None:
                                raise HunterQuotaError("Hunter 可用余额未知")
                            await repo.hunter_budget_observe(scope, available, checkpoint=checkpoint)
                        budget_day = await repo.reserve_hunter_budget(scope, 50)
                        if not budget_day:
                            raise HunterQuotaError("Hunter 当日共享采集预算不足")
                    consumed_points = None
                    try:
                        data = await hunter_search(ctx, key=creds["api_key"], syntax=f'domain="{root}"',
                                                   page=page, page_size=50)
                        consumed_points = data.get("consumed_points")
                    except HunterError as exc:
                        consumed_points = exc.consumed_points
                        raise
                    finally:
                        if repo is not None:
                            await repo.settle_hunter_budget(scope, 50, budget_day=budget_day, consumed_points=consumed_points)
                except SourceFailure:
                    raise
                except HunterError as exc:
                    if exc.code == 429:
                        wait = max(60, exc.retry_after)
                        if repo is not None:
                            await repo.cooldown_hunter(scope, wait)
                            await repo.cool_subdomain_source("hunter", wait)
                        raise SourceFailure("RATE_LIMITED", str(exc), retry_after=wait,
                                            http_status=getattr(ctx, "http_status", None)) from None
                    raise SourceFailure("BUSINESS_ERROR", str(exc)) from None
                except Exception:
                    raise SourceFailure("BUSINESS_ERROR", "Hunter 账户、额度或国内出口验证失败") from None
                records, total, size = data["arr"], data["total"], 50
            fetched += len(records)
            more = fetched < total
            if not records and more:
                raise SourceFailure("INCOMPLETE", "来源 total 与分页记录不一致")
            yield CandidateBatch(tuple(sorted(names_from(records, root))), str(page + 1) if more else None,
                                 not more, total)
            if not more:
                break
            page += 1

    async def _public_pages(self, ctx, root):
        sid = self.spec.id
        if sid == "crtsh":
            data = payload(await ctx.get("https://crt.sh/", params={"q": f"%.{root}", "output": "json"}))
            if not isinstance(data, list):
                raise SourceFailure("INVALID_RESPONSE", "证书来源返回结构异常")
            yield CandidateBatch(tuple(sorted(names_from(data, root))))
        elif sid == "certspotter":
            url, params = "https://api.certspotter.com/v1/issuances", {
                "domain": root, "include_subdomains": "true", "expand": "dns_names"}
            headers = {"Authorization": "Bearer " + ctx.credentials["api_key"]} if ctx.credentials.get("api_key") else {}
            visited = set()
            while url:
                if url in visited:
                    raise SourceFailure("INCOMPLETE", "来源重复分页游标")
                visited.add(url)
                response = await ctx.get(url, params=params, headers=headers)
                data = payload(response)
                if not isinstance(data, list):
                    raise SourceFailure("INVALID_RESPONSE", "证书来源返回结构异常")
                next_url = response.links.get("next", {}).get("url")
                next_url = urljoin(str(response.url), next_url) if next_url else None
                yield CandidateBatch(tuple(sorted(names_from([r.get("dns_names", []) for r in data], root))),
                                     next_url, not next_url, coverage_note="仅包含未过期证书")
                url, params = next_url, None
        elif sid == "hackertarget":
            text = checked_html(await ctx.get("https://api.hackertarget.com/hostsearch/", params={"q": root}))
            if re.search(r"^(error|API count exceeded)|rate limit|quota", text, re.I):
                raise SourceFailure("QUOTA_EXCEEDED", "HackerTarget 配额或查询失败")
            rows = [line.split(",")[0] for line in text.splitlines() if line.strip()]
            limited = len(rows) >= 500
            yield CandidateBatch(tuple(sorted(names_from(rows, root))), complete=not limited,
                                 coverage_note="免费端点最多可见 500 行" if limited else None)
        elif sid == "urlscan":
            params = {"q": f"domain:{root}", "size": 100}
            headers = {"API-Key": ctx.credentials["api_key"]} if ctx.credentials.get("api_key") else {}
            cursors = set()
            while True:
                data = payload(await ctx.get("https://urlscan.io/api/v1/search/", params=params, headers=headers))
                records = require_records(data, "results")
                more = bool(data.get("has_more"))
                cursor = records[-1].get("sort") if records and more else None
                if more and (not cursor or str(cursor) in cursors):
                    raise SourceFailure("INCOMPLETE", "urlscan 缺少有效续页游标")
                yield CandidateBatch(tuple(sorted(names_from(records, root))), str(cursor) if more else None, not more)
                if not more:
                    break
                cursors.add(str(cursor))
                params["search_after"] = ",".join(map(str, cursor))
        elif sid == "wayback":
            # CDX resumeKey streams pages, unlike limit=2000 (silent truncation).
            params = {"url": f"*.{root}/*", "output": "json", "fl": "original",
                      "collapse": "urlkey", "pageSize": 1000, "showResumeKey": "true"}
            seen = set()
            while True:
                response = await ctx.get("https://web.archive.org/cdx/search/cdx", params=params)
                parts = response.text.strip().split("\n\n")
                try:
                    data = json.loads(parts[0])
                except ValueError:
                    raise SourceFailure("INVALID_RESPONSE", "Wayback 返回非预期分页数据") from None
                cursor = parts[1].strip() if len(parts) > 1 else None
                yield CandidateBatch(tuple(sorted(names_from(data, root))), cursor, not cursor)
                if not cursor:
                    break
                if cursor in seen:
                    raise SourceFailure("INCOMPLETE", "Wayback 重复续页游标")
                seen.add(cursor)
                params["resumeKey"] = cursor
        elif sid in {"rapiddns", "ip138", "chaziyu"}:
            url = {"rapiddns": f"https://rapiddns.io/subdomain/{root}?full=1",
                   "ip138": f"https://site.ip138.com/{root}/domain.htm",
                   "chaziyu": f"https://chaziyu.com/{root}/"}[sid]
            text = checked_html(await ctx.get(url))
            # Table/link fields only; avoid matching navigation/script junk.
            from app.subdomains import _RapidDNSParser
            parser = _RapidDNSParser()
            parser.feed(text)
            values = parser.values + re.findall(r'<a[^>]*>([^<]+)</a>', text, re.I)
            if not values and not re.search(r"暂无|没有|no (results|records)|<table", text, re.I):
                raise SourceFailure("INVALID_RESPONSE", "来源页面缺少结果结构")
            yield CandidateBatch(tuple(sorted(names_from(values, root))))
        elif sid == "robtex":
            data = ndjson(await ctx.get(f"https://freeapi.robtex.com/pdns/forward/{root}"))
            if any(not isinstance(row, dict) or "rrname" not in row for row in data):
                raise SourceFailure("INVALID_RESPONSE", "Robtex 缺少 rrname 字段")
            yield CandidateBatch(tuple(sorted(names_from([r["rrname"] for r in data], root))))
        elif sid in {"myssl", "racent"}:
            url = "https://myssl.com/api/v1/discover_sub_domain" if sid == "myssl" else "https://face.racent.com/tool/query_ctlog"
            page = 1
            while True:
                params = {"domain" if sid == "myssl" else "keyword": root, "page": page}
                if ctx.credentials.get("token"):
                    params["token"] = ctx.credentials["token"]
                response = await ctx.get(url, params=params)
                data = payload(response)
                if "data" not in data:
                    raise SourceFailure("INVALID_RESPONSE", "证书来源缺少 data 字段")
                result = data["data"]
                more = isinstance(result, dict) and page < int(result.get("total_pages") or 1)
                yield CandidateBatch(tuple(sorted(names_from(result, root))), str(page+1) if more else None,
                                     not more, coverage_note="实验来源，覆盖窗口由上游决定")
                if not more:
                    break
                page += 1
        elif sid == "chaos_dataset":
            data = payload(await ctx.get("https://chaos-data.projectdiscovery.io/index.json"))
            rows = data if isinstance(data, list) else require_records(data, "data")
            # Only a dataset explicitly listing the authorized root can be
            # downloaded; never enumerate unrelated projects in the index.
            for row in rows:
                domains = row.get("domains") or []
                # The published index currently names programs rather than
                # listing roots. An exact project slug match is an optional
                # dataset lookup, never permission to resolve its other roots.
                slug = urlsplit(row.get("URL") or row.get("url") or "").path.rsplit("/", 1)[-1].removesuffix(".zip").casefold()
                root_label = root.split(".", 1)[0]
                if root not in domains and (domains or slug not in {root, root_label}):
                    continue
                url = row.get("URL") or row.get("url")
                if not isinstance(url, str) or urlsplit(url).hostname != "chaos-data.projectdiscovery.io":
                    raise SourceFailure("UNSAFE_URL", "公开数据集下载地址不在允许域名内")
                response = await ctx.get(url)
                try:
                    with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
                        if sum(entry.file_size for entry in archive.infolist()) > 32 * 1024 * 1024:
                            raise SourceFailure("RESPONSE_TOO_LARGE", "数据集总解压大小超过安全上限")
                        for entry in archive.infolist():
                            if entry.file_size > 16 * 1024 * 1024 or entry.compress_size == 0 and entry.file_size:
                                raise SourceFailure("RESPONSE_TOO_LARGE", "数据集解压大小超过安全上限")
                            # Read in memory, never extract untrusted paths.
                            text = archive.read(entry).decode("utf-8", errors="replace")
                            yield CandidateBatch(tuple(sorted(names_from(text, root))), coverage_note="仅覆盖公开项目数据集")
                except zipfile.BadZipFile:
                    raise SourceFailure("INVALID_RESPONSE", "公开数据集不是有效 ZIP") from None
        elif sid == "web_metadata":
            async for batch in self._web_metadata(ctx, root):
                yield batch

    async def _key_pages(self, ctx, root):
        sid, creds = self.spec.id, ctx.credentials
        headers, base_params, extra = key_auth(sid, creds)
        if sid == "github":
            headers["Accept"] = "application/vnd.github.text-match+json"
        endpoint = KEY_APIS[sid][0].format(root=root, zone=creds.get("zone_id", ""))
        if sid == "cloudflare":
            # Token possession alone does not authorize collecting another zone.
            response = await ctx.get(f"https://api.cloudflare.com/client/v4/zones/{creds['zone_id']}", headers=headers)
            zone = payload(response).get("result", {}).get("name")
            if zone != root:
                raise SourceFailure("SCOPE_MISMATCH", "Cloudflare Zone 与授权根域不一致")
        if sid == "fullhunt" and creds.get("base_url") in {"enterprise", "https://enterprise-api.fullhunt.io/api/v1/"}:
            endpoint = endpoint.replace("fullhunt.io", "enterprise-api.fullhunt.io")
        page, fetched, visited = 1, 0, set()
        while True:
            params, body = dict(base_params), None
            if sid == "quake":
                body = {"query": f'domain: "{root}"', "start": fetched, "size": 100}
            elif sid == "zoomeye":
                body = {"qbase64": base64.b64encode(f'domain="{root}"'.encode()).decode(), "page": page, "pagesize": 100}
            elif sid == "censys":
                body = {"query": f'host.dns.names: *.{root}', "page_size": getattr(ctx, "test_limit", 100)}
                if page > 1:
                    body["page_token"] = cursor
            elif sid == "github":
                params.update(q=f'"{root}"', per_page=100, page=page)
            elif sid == "netlas":
                params.update(q=f"domain:*.{root}", start=fetched)
            elif sid in {"shodan", "otx", "cloudflare", "dnsdumpster", "binaryedge", "threatbook"}:
                params["page"] = page
                if sid == "cloudflare":
                    params["per_page"] = 100
                if sid == "threatbook":
                    params.update(resource=root, page_size=getattr(ctx, "test_limit", 100))
            elif sid == "chinaz":
                params.update(domain=root, page=page)
            elif sid == "virustotal":
                params["limit"] = 40
            response = await (ctx.post(endpoint, json=body, headers=headers, **extra) if body is not None
                              else ctx.get(endpoint, params=params, headers=headers, **extra))
            if sid in {"dnsdb", "circl"}:
                data = ndjson(response)
                if sid == "dnsdb":
                    records = [r["obj"] for r in data if isinstance(r, dict) and "obj" in r]
                    terminal = next((r for r in reversed(data) if r.get("cond") in {"succeeded", "limited", "failed"}), {})
                    if terminal.get("cond") == "failed":
                        raise SourceFailure("BUSINESS_ERROR", "DNSDB 查询未完成")
                    limited = terminal.get("cond") != "succeeded"
                else:
                    records, limited = data, False
                yield CandidateBatch(tuple(sorted(names_from(records, root))), complete=not limited,
                                     coverage_note="许可型被动 DNS；上游截断" if limited else "许可型被动 DNS")
                break
            data = payload(response)
            cursor, total, more, limited, note = None, None, False, False, None
            if sid == "quake":
                records = require_records(data, "data")
                total = data.get("meta", {}).get("pagination", {}).get("total")
                more = fetched + len(records) < int(total or 0)
            elif sid == "zoomeye":
                records = require_records(data, "data")
                total = data.get("total")
                more = fetched + len(records) < int(total or 0)
            elif sid == "censys":
                result = data.get("result", {})
                records = require_records(result, "hits")
                cursor = result.get("links", {}).get("next") or result.get("next_page_token")
                more = bool(cursor)
            elif sid == "shodan":
                records = require_records(data, "subdomains")
                records = [name + "." + root if not name.endswith("." + root) else name for name in records]
                more = bool(data.get("more"))
            elif sid == "securitytrails":
                records = [name + "." + root for name in require_records(data, "subdomains")]
            elif sid == "virustotal":
                records = require_records(data, "data")
                cursor = data.get("links", {}).get("next")
                more = bool(cursor)
                note = "v3 直接子域关系；受许可与账户额度限制"
            elif sid in {"chaos", "fullhunt", "bevigil"}:
                records = require_records(data, "subdomains" if sid != "fullhunt" else "hosts")
                if sid == "chaos":
                    records = [name + "." + root if not name.endswith("." + root) else name for name in records]
            elif sid == "github":
                records = require_records(data, "items")
                # Code search metadata has no matched domain contents. Fetch
                # text-match fragments (not private raw files or secrets).
                total = int(data.get("total_count") or 0)
                more = fetched + len(records) < min(total, 1000)
                limited = bool(data.get("incomplete_results")) or total > 1000
                note = "仅已授权可见代码片段，GitHub 最多返回 1000 项" if limited else None
            elif sid == "cloudflare":
                records = require_records(data, "result")
                info = data.get("result_info", {})
                total = info.get("total_count")
                more = page < int(info.get("total_pages") or 1)
            elif sid == "netlas":
                records = require_records(data, "items")
                total = data.get("count", data.get("total"))
                more = fetched + len(records) < int(total) if total is not None else bool(records)
                if page >= 10 and more:
                    more, limited, note = False, True, "账户可见页数上限，结果不完整"
            elif sid == "leakix":
                records = data if isinstance(data, list) else require_records(data, "subdomains")
            elif sid == "otx":
                records = require_records(data, "passive_dns")
                more = bool(data.get("has_next"))
                note = "OTX Key 被动 DNS，非免密来源"
            elif sid == "dnsdumpster":
                if not isinstance(data, dict) or "a" not in data:
                    raise SourceFailure("INVALID_RESPONSE", "DNSDumpster 缺少预期记录")
                records = data.get("a", []) + data.get("cname", []) + data.get("mx", []) + data.get("ns", [])
                total = data.get("total")
                more = fetched + len(records) < int(total) if total is not None else bool(data.get("has_more"))
                limited = not more and len(data.get("a", [])) >= 50 and total is None
                note = "官方 API，免费账户最多 50 条；未宣称无限覆盖" if limited else None
            elif sid == "binaryedge":
                records = require_records(data, "events")
                total = data.get("total")
                more = fetched + len(records) < int(total or 0)
            elif sid == "threatbook":
                result = data.get("data", {})
                records = require_records(result, "sub_domains")
                total = result.get("total")
                more = fetched + len(records) < int(total or 0)
            elif sid == "chinaz":
                result = data.get("Result", data.get("data", {}))
                records = result if isinstance(result, list) else result.get("list", result.get("subdomains"))
                if not isinstance(records, list):
                    raise SourceFailure("INVALID_RESPONSE", "站长 API 缺少记录数组")
                total = data.get("Total", data.get("total"))
                more = fetched + len(records) < int(total or 0)
            else:
                raise SourceFailure("INVALID_RESPONSE", "未识别的数据源协议")
            if more and not records:
                raise SourceFailure("INCOMPLETE", "来源 total 或游标与记录不一致")
            fetched += len(records)
            yield CandidateBatch(tuple(sorted(names_from(records, root))), str(cursor or page + 1) if more else None,
                                 not more and not limited, int(total) if total is not None else None, note)
            if not more:
                break
            if cursor:
                if cursor in visited:
                    raise SourceFailure("INCOMPLETE", "来源重复续页游标")
                visited.add(cursor)
                if sid == "virustotal":
                    endpoint = cursor
            page += 1

    async def _virustotal(self, ctx, root):
        headers, _, extra = key_auth("virustotal", ctx.credentials)
        pending, queried = deque([root]), set()
        while pending:
            domain = pending.popleft()
            if domain in queried:
                continue
            queried.add(domain)
            url = f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains"
            visited = set()
            while url:
                if url in visited:
                    raise SourceFailure("INCOMPLETE", "VirusTotal 返回重复续页游标")
                visited.add(url)
                data = payload(await ctx.get(url, headers=headers, params={"limit": 40}, **extra))
                records = require_records(data, "data")
                names = sorted(names_from(records, root))
                pending.extend(name for name in names if name not in queried)
                url = data.get("links", {}).get("next")
                yield CandidateBatch(tuple(names), cursor=url, complete=not url,
                                     coverage_note="v3 子域关系递归分页，受账户许可与额度限制")

    async def _web_metadata(self, ctx, root):
        from app.subdomains import _public_ips
        resolver = ctx.resolver or system_resolver()
        resolved = await resolver.resolve(root)
        if not resolved or not _public_ips(resolved.ips):
            raise SourceFailure("UNSAFE_TARGET", "元数据目标未解析为公共 IP")
        # HTTPS via a pinned public IP preserves Host + TLS SNI through the
        # proxy, eliminating the validate-then-proxy-rebind SSRF gap.
        address = resolved.ips[0]
        authority = f"[{address}]" if ":" in address else address
        original = getattr(ctx, "origin", None)
        for path in ("robots.txt", "sitemap.xml", "crossdomain.xml", ""):
            response = await ctx.get(f"https://{authority}/{path}", headers={"Host": root},
                                     extensions=sni_extensions(root))
            names = names_from(response.text, root) | names_from(response.headers.get("content-security-policy", ""), root)
            stream = response.extensions.get("network_stream")
            ssl_object = stream.get_extra_info("ssl_object") if stream else None
            if ssl_object:
                names |= names_from([v for kind, v in ssl_object.getpeercert().get("subjectAltName", ()) if kind == "DNS"], root)
            yield CandidateBatch(tuple(sorted(names)), coverage_note="显式站点元数据 / CSP / TLS SAN 轻探")
        if original:
            ctx.origin = original

    async def test(self, ctx, mode, allow_quota_consumption=False):
        sid = self.spec.id
        result = SourceTestResult()
        if sid == "web_metadata":
            result.status, result.hint = "skipped", "站点元数据须在授权任务中显式 checks=web_metadata，未发出请求"
            return result
        if self.spec.auth_mode == "required" and any(
            f["required"] and not ctx.credentials.get(f["name"]) for f in self.spec.credential_fields):
            result.status, result.hint = "skipped", "缺少必填凭证，未发送请求"
            return result
        if mode == "connectivity":
            # Homepage connectivity proves neither auth nor collection ability.
            response = await ctx.get(self.spec.homepage)
            checked_html(response)
            result.ok, result.status, result.http_status = True, "ok", response.status_code
            result.checks["connectivity"] = "ok"
            return result
        if sid == "netlas" and not ctx.credentials:
            result.status, result.hint = "skipped", "匿名模式没有密钥可验证，可使用连通测试"
            return result
        if sid == "fullhunt" and not allow_quota_consumption:
            result.status, result.hint = "skipped", "FullHunt auth/status 成本未获账户确认，需允许消耗额度"
            return result
        if sid == "fofa":
            response = await ctx.get("https://fofa.info/api/v1/info/my", params={
                "key": ctx.credentials["api_key"], "email": ctx.credentials.get("email", "")})
            data = payload(response)
        elif sid == "hunter":
            from app.hunter import hunter_balance
            try:
                data = await hunter_balance(ctx, key=ctx.credentials["api_key"])
            except SourceFailure:
                raise
            except Exception:
                raise SourceFailure("AUTH_FAILED", "Hunter 凭证或国内出口验证失败") from None
            result.quota.update(remaining=data.get("rest_free_point"), limit=data.get("day_free_point"), unit="free_points")
        elif sid in KEY_APIS:
            endpoint = KEY_APIS[sid][1]
            if not endpoint:
                if not allow_quota_consumption:
                    result.status, result.hint = "skipped", "来源没有已确认的零配额验证接口，需允许消耗额度"
                    return result
                # Only explicitly opted-in tests may perform a minimal lookup
                # of the reserved example root. No collection results are saved.
                ctx.test_limit = 1
                async for _batch in self.collect(ctx, "example.com"):
                    break
                result.quota_consumed = True
            else:
                headers, params, extra = key_auth(sid, ctx.credentials)
                endpoint = endpoint.format(key=ctx.credentials.get("api_key", ""))
                if sid == "fullhunt" and ctx.credentials.get("base_url") in {"enterprise", "https://enterprise-api.fullhunt.io/api/v1/"}:
                    endpoint = endpoint.replace("fullhunt.io", "enterprise-api.fullhunt.io")
                response = await (ctx.post(endpoint, headers=headers, **extra) if sid == "zoomeye"
                                  else ctx.get(endpoint, params=params, headers=headers, **extra))
                data = payload(response)
                if sid == "fullhunt":
                    result.quota.update(note="auth/status 成本以账户协议为准")
        else:
            # Optional/free sources: no arbitrary domain enumerations in tests.
            response = await ctx.get(self.spec.homepage)
            checked_html(response)
        result.ok, result.status, result.http_status = True, "ok", ctx.http_status
        result.checks.update(connectivity="ok", credentials="ok" if ctx.credentials else "unverified")
        return result


class DNSCollector(BaseSubdomainCollector):
    def __init__(self, spec):
        self.spec = spec

    async def collect(self, ctx, root):
        from app.subdomains import SRV_PREFIXES
        resolver = ctx.resolver or system_resolver()
        queries = [(root, kind) for kind in ("MX", "NS", "SOA", "TXT", "SRV")] if self.spec.id == "dns_records" else [
            (f"{prefix}.{root}", "SRV") for prefix in SRV_PREFIXES]
        tasks = [asyncio.create_task(resolver.records(host, kind)) for host, kind in queries]
        try:
            for task in asyncio.as_completed(tasks):
                answer = await task
                names = names_from([r.to_text() for r in answer] if answer else [], root)
                yield CandidateBatch(tuple(sorted(names)), requests=0, coverage_note="系统解析器记录查询，无 HTTP")
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def test(self, ctx, mode, allow_quota_consumption=False):
        resolver = ctx.resolver or system_resolver()
        # Resolver configuration check needs no arbitrary public probe.
        ok = bool(resolver.resolver.nameservers)
        return SourceTestResult(ok=ok, status="ok" if ok else "failed",
                                checks={"connectivity": "ok" if ok else "failed",
                                        "credentials": "unverified", "capability": "unverified"})
