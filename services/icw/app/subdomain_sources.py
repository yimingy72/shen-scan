"""Encrypted credential center and the sole FOFA/Hunter configuration truth."""
from __future__ import annotations

import asyncio
import json
import os
import stat
import tempfile
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from .subdomain_engine.base import SourceFailure, SourceTestResult
from .subdomain_engine.catalog import CATALOG, CATALOG_VERSION, GROUPS, get_spec
from .subdomain_engine.registry import get_collector
from .subdomain_engine.transport import proxy_routes, source_context


def credentials_fernet() -> Fernet:
    value = os.environ.get("SUBDOMAIN_CREDENTIALS_KEY", "").strip()
    if not value:
        keyfile = os.environ.get("SUBDOMAIN_CREDENTIALS_KEY_FILE", "")
        if keyfile:
            try:
                value = Path(keyfile).read_text().strip()
            except OSError:
                raise SourceFailure("CREDENTIALS_KEY_UNAVAILABLE", "无法读取子域名凭证密钥文件") from None
        elif os.environ.get("SUBDOMAIN_CREDENTIALS_ENV", "production") in {"development", "test"}:
            # Explicit dev/test opt-in. Stable, private local key, never derive
            # an encryption key from a public value or a database password.
            path = Path(os.environ.get("SUBDOMAIN_CREDENTIALS_DEV_KEY_FILE",
                                       str(Path.home() / ".local/share/asset-workbench/subdomain.key")))
            try:
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                if not path.exists():
                    # Publish a fully written file atomically. Two development
                    # processes must never read a just-created empty key file.
                    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".subdomain-key-")
                    try:
                        with os.fdopen(fd, "wb") as output:
                            output.write(Fernet.generate_key())
                            output.flush()
                            os.fsync(output.fileno())
                        try:
                            os.link(temporary, path)
                        except FileExistsError:
                            pass
                    finally:
                        os.unlink(temporary)
                if stat.S_IMODE(path.stat().st_mode) & 0o077:
                    raise OSError("unsafe permissions")
                value = path.read_text().strip()
            except OSError:
                raise SourceFailure("CREDENTIALS_KEY_UNAVAILABLE", "开发凭证密钥文件不可用或权限不安全") from None
        else:
            raise SourceFailure("CREDENTIALS_KEY_UNAVAILABLE", "请为 API 与 worker 配置相同 SUBDOMAIN_CREDENTIALS_KEY 或密钥文件")
    try:
        return Fernet(value.encode("ascii"))
    except (ValueError, UnicodeError):
        raise SourceFailure("CREDENTIALS_KEY_UNAVAILABLE", "子域名凭证加密主密钥格式无效") from None


def encrypt_credentials(source_id: str, values: dict) -> bytes | None:
    if not values:
        return None
    return credentials_fernet().encrypt(json.dumps({"source_id": source_id, "values": values},
                                                   sort_keys=True).encode())


def decrypt_credentials(source_id: str, ciphertext: bytes | None) -> dict:
    if not ciphertext:
        return {}
    try:
        data = json.loads(credentials_fernet().decrypt(bytes(ciphertext)))
        if data["source_id"] != source_id or not isinstance(data["values"], dict):
            raise ValueError()
        if any(not isinstance(k, str) or not isinstance(v, str) for k, v in data["values"].items()):
            raise ValueError()
        return data["values"]
    except (InvalidToken, ValueError, TypeError, KeyError):
        raise SourceFailure("CREDENTIALS_CORRUPTED", "凭证密文损坏、主密钥不匹配或来源绑定无效，请恢复密钥或重新配置") from None


def credentials_key_available() -> bool:
    """Whether a master key can be constructed, without touching any ciphertext."""
    try:
        credentials_fernet()
        return True
    except SourceFailure:
        return False


CREDENTIAL_FAILURE_CODES = {"CREDENTIALS_KEY_UNAVAILABLE", "CREDENTIALS_CORRUPTED"}


def credential_failure_reason(error: SourceFailure) -> str:
    return ("credentials_key_unavailable" if error.code == "CREDENTIALS_KEY_UNAVAILABLE"
            else "credentials_corrupted")


def default_settings(spec):
    return {"source_id": spec.id, "enabled": spec.default_enabled, "proxy_mode": spec.proxy_mode,
            "public_values": {}, "credentials_ciphertext": None, "revision": 0,
            "credential_revision": 0, "last_test": None, "updated_at": None}


def validate_credentials(spec, values):
    if not isinstance(values, dict):
        raise SourceFailure("VALIDATION_ERROR", "credentials 必须是字段对象")
    fields = {f["name"]: f for f in spec.credential_fields}
    for name, value in values.items():
        if name not in fields:
            raise SourceFailure("VALIDATION_ERROR", "凭证包含未知字段")
        if not isinstance(value, str) or not value.strip() or len(value) > fields[name].get("max_length", 4096):
            raise SourceFailure("VALIDATION_ERROR", "凭证字段不能为空且必须符合长度限制")
        if any(c in value for c in ("\n", "\r", "\x00")) or "*" in value or "•" in value or "●" in value:
            raise SourceFailure("VALIDATION_ERROR", "凭证字段不能使用掩码、换行或无效字符")
        if name == "base_url" and value not in {"standard", "enterprise", "https://fullhunt.io/api/v1/", "https://enterprise-api.fullhunt.io/api/v1/"}:
            raise SourceFailure("VALIDATION_ERROR", "FullHunt 入口仅允许已登记的官方 API 地址")
        if name == "zone_id" and (len(value) != 32 or any(c not in "0123456789abcdef" for c in value.lower())):
            raise SourceFailure("VALIDATION_ERROR", "Cloudflare Zone ID 格式无效")
    return {name: value.strip() for name, value in values.items()}


def check_revision(row, if_match):
    if if_match is None:
        return
    text = str(if_match).strip()
    if text.startswith('"') and text.endswith('"'):
        text = text[1:-1]
    if not text.isdigit() or int(text) != row["revision"]:
        raise SourceFailure("REVISION_CONFLICT", "配置已更新，请刷新后重试")


class SubdomainSourceService:
    def __init__(self, repo):
        self.repo = repo

    async def load(self, source_id):
        spec = get_spec(source_id)
        row = await self.repo.get_subdomain_source_settings(source_id)
        if row is None and source_id in {"fofa", "hunter"}:
            row = await self.repo.migrate_legacy_subdomain_credentials(source_id)
        row = dict(row) if row else default_settings(spec)
        credentials = {**(row.get("public_values") or {}),
                       **decrypt_credentials(source_id, row.get("credentials_ciphertext"))}
        return spec, row, credentials

    async def load_safe(self, source_id):
        """Load one source without turning a credential fault into an outage.

        Only the credential envelope degrades (missing/rotated master key or
        corrupt ciphertext); database and programming errors still propagate.
        The returned error is a ``SourceFailure`` so callers can expose its
        structured code without reading any ciphertext.
        """
        try:
            spec, row, values = await self.load(source_id)
            return spec, row, values, None
        except SourceFailure as exc:
            if exc.code not in CREDENTIAL_FAILURE_CODES:
                raise
            spec = get_spec(source_id)
            row = await self.repo.get_subdomain_source_settings(source_id)
            row = dict(row) if row else default_settings(spec)
            return spec, row, dict(row.get("public_values") or {}), exc

    def view(self, spec, row, values, config=None, credential_error=None):
        fields = spec.credential_fields
        missing = [f["name"] for f in fields if f["required"] and not values.get(f["name"])]
        configured = bool(values) and not missing
        reason = "retired" if spec.availability == "retired" else "disabled" if not row["enabled"] else (
            "not_configured" if spec.auth_mode == "required" and missing else None)
        if credential_error is not None:
            # A single broken envelope must not imply that neighbouring sources
            # are broken too. Keep the row visible so the operator can clear the
            # unusable ciphertext and configure the source again.
            configured = False
            reason = credential_failure_reason(credential_error)
        elif not reason and config is not None and spec.network_transport != "system_dns" and not proxy_routes(config, row["proxy_mode"]):
            reason = "proxy_unavailable"
        metadata = {k: v for k, v in spec.as_dict().items() if k not in {"default_enabled", "min_interval_seconds"}}
        return {**metadata, "docs_url": spec.homepage, "credential_status": {f["name"]: {"configured": bool(values.get(f["name"]))} for f in fields},
                "public_values": {f["name"]: values[f["name"]] for f in fields if not f["secret"] and f["name"] in values},
                "configured": configured, "missing_fields": missing, "enabled": row["enabled"],
                "eligible": reason is None, "blocked_reason": reason, "proxy_mode": row["proxy_mode"],
                "credential_error": credential_error.as_dict() if credential_error is not None else None,
                "last_test": row.get("last_test"), "revision": row["revision"],
                "credential_revision": row["credential_revision"], "updated_at": row.get("updated_at")}

    async def list(self):
        config = await self.repo.get_runtime_config()
        items = []
        for sid in CATALOG:
            spec, row, values, credential_error = await self.load_safe(sid)
            items.append(self.view(spec, row, values, config, credential_error))
        return {"catalog_version": CATALOG_VERSION,
                "policy": {"http_proxy_required": True, "dns_mode": "system", "secret_readback": "configured_only"},
                "groups": GROUPS, "proxy_pools": {mode: {"available_count": len(proxy_routes(config, mode))}
                                                  for mode in ("pool", "cn_pool", "overseas_pool")}, "items": items}

    async def patch(self, source_id, changes, if_match=None):
        spec, row, values = await self.load(source_id)
        check_revision(row, if_match)
        if spec.availability == "retired":
            raise SourceFailure("SOURCE_RETIRED", "历史来源不可修改、启用或派发")
        if not isinstance(changes, dict) or set(changes) - {"enabled", "proxy_mode", "credentials"}:
            raise SourceFailure("VALIDATION_ERROR", "配置包含未知字段")
        updated = dict(row)
        if "enabled" in changes:
            if type(changes["enabled"]) is not bool:
                raise SourceFailure("VALIDATION_ERROR", "enabled 必须为布尔值")
            updated["enabled"] = changes["enabled"]
        if "proxy_mode" in changes:
            if changes["proxy_mode"] not in spec.allowed_proxy_modes:
                raise SourceFailure("VALIDATION_ERROR", "此来源不支持所选代理模式")
            updated["proxy_mode"] = changes["proxy_mode"]
        if "credentials" in changes:
            new_values = validate_credentials(spec, changes["credentials"])
            if new_values:
                values.update(new_values)
                updated["public_values"] = {f["name"]: values[f["name"]] for f in spec.credential_fields
                                            if not f["secret"] and f["name"] in values}
                updated["credentials_ciphertext"] = encrypt_credentials(source_id, {
                    f["name"]: values[f["name"]] for f in spec.credential_fields if f["secret"] and f["name"] in values})
                updated["credential_revision"] += 1
                updated["last_test"] = None
        saved = await self.repo.save_subdomain_source_settings(updated, row["revision"])
        if not saved:
            raise SourceFailure("REVISION_CONFLICT", "配置已更新，请刷新后重试")
        return self.view(spec, dict(saved), values, await self.repo.get_runtime_config())

    async def clear(self, source_id, if_match=None, include_public=False):
        spec, row, values, credential_error = await self.load_safe(source_id)
        check_revision(row, if_match)
        if credential_error is not None:
            # Recovery path: the ciphertext cannot be read with the current key,
            # but the operator must still be able to discard it and configure
            # the source again. Public values remain readable and are preserved
            # unless explicitly included.
            cleared = [f["name"] for f in spec.credential_fields if f["secret"]]
            if include_public:
                cleared += [f["name"] for f in spec.credential_fields
                            if not f["secret"] and values.get(f["name"])]
            values = {k: v for k, v in values.items() if k not in cleared}
        else:
            cleared = [f["name"] for f in spec.credential_fields if values.get(f["name"]) and (f["secret"] or include_public)]
            if cleared:
                values = {k: v for k, v in values.items() if k not in cleared}
        if cleared:
            row.update(credentials_ciphertext=None, public_values=values, last_test=None,
                       credential_revision=row["credential_revision"] + 1)
            saved = await self.repo.save_subdomain_source_settings(row, row["revision"])
            if not saved:
                raise SourceFailure("REVISION_CONFLICT", "配置已更新，请刷新后重试")
            row = dict(saved)
        return {"source": self.view(spec, row, values, await self.repo.get_runtime_config()), "cleared_fields": cleared}

    async def test(self, source_id, request, if_match=None):
        spec, row, values = await self.load(source_id)
        check_revision(row, if_match)
        if spec.availability == "retired":
            raise SourceFailure("SOURCE_RETIRED", "历史来源不可测试或派发")
        if not isinstance(request, dict) or set(request) - {"mode", "credentials", "proxy_mode", "allow_quota_consumption"}:
            raise SourceFailure("VALIDATION_ERROR", "测试请求字段无效")
        mode = request.get("mode", "connectivity")
        if mode not in {"connectivity", "credentials"} or type(request.get("allow_quota_consumption", False)) is not bool:
            raise SourceFailure("VALIDATION_ERROR", "测试模式或配额选项无效")
        temporary = "credentials" in request or "proxy_mode" in request
        if "credentials" in request:
            values.update(validate_credentials(spec, request["credentials"]))
        proxy_mode = request.get("proxy_mode", row["proxy_mode"])
        if spec.network_transport != "system_dns" and proxy_mode not in spec.allowed_proxy_modes:
            raise SourceFailure("VALIDATION_ERROR", "此来源不支持所选代理模式")
        started = time.monotonic()
        result, context = SourceTestResult(), None
        if spec.auth_mode == "required" and any(f["required"] and not values.get(f["name"]) for f in spec.credential_fields):
            result.status, result.hint = "skipped", "缺少必填凭证，未发送请求"
        else:
            config = await self.repo.get_runtime_config()
            try:
                async with asyncio.timeout(10):
                    async with source_context(spec, config, values, self.repo, proxy_mode=proxy_mode) as ctx:
                        context = ctx
                        result = await get_collector(source_id).test(ctx, mode, request.get("allow_quota_consumption", False))
            except TimeoutError:
                result.error = SourceFailure("TIMEOUT", "测试超过 10 秒截止时间").as_dict()
            except SourceFailure as exc:
                if exc.code in {"PROXY_UNAVAILABLE", "PROXY_MODE_INVALID"}:
                    raise
                result.error = exc.as_dict()
                result.http_status = exc.http_status or getattr(context, "http_status", None)
                if result.http_status:
                    result.checks["connectivity"] = "ok"
                    if mode == "credentials" and exc.code in {"AUTH_FAILED", "BUSINESS_ERROR"}:
                        result.checks["credentials"] = "failed"
            except Exception:
                result.error = SourceFailure("INVALID_RESPONSE", "来源测试响应异常").as_dict()
        response = {"source_id": source_id, "mode": mode, **asdict(result),
                    "latency_ms": int((time.monotonic() - started) * 1000),
                    "checked_at": datetime.now(timezone.utc).isoformat(), "persisted": False,
                    "wait_ms": 0, "settings_revision": row["revision"], "credential_revision": row["credential_revision"]}
        if not temporary:
            response["persisted"] = await self.repo.save_subdomain_source_test(source_id, row["revision"], response)
        return response

    async def test_batch(self, request):
        if not isinstance(request, dict) or set(request) - {"source_ids", "mode"}:
            raise SourceFailure("VALIDATION_ERROR", "批量测试请求字段无效")
        ids = request.get("source_ids")
        if not isinstance(ids, list) or not 1 <= len(ids) <= len(CATALOG) or any(not isinstance(s, str) for s in ids):
            raise SourceFailure("VALIDATION_ERROR", "source_ids 必须为有效数据源列表")
        for sid in ids:
            get_spec(sid)
        if request.get("mode", "connectivity") not in {"connectivity", "credentials"}:
            raise SourceFailure("VALIDATION_ERROR", "测试模式无效")
        sem = asyncio.Semaphore(5)
        async def one(sid):
            async with sem:
                try:
                    return await self.test(sid, {"mode": request.get("mode", "connectivity")})
                except SourceFailure as exc:
                    return {"source_id": sid, "mode": request.get("mode", "connectivity"),
                            **asdict(SourceTestResult(error=exc.as_dict())), "latency_ms": 0,
                            "checked_at": datetime.now(timezone.utc).isoformat(), "persisted": False}
        items = await asyncio.gather(*(one(s) for s in dict.fromkeys(ids)))
        return {"items": items, "ok": sum(bool(i["ok"]) for i in items),
                "skipped": sum(i["status"] == "skipped" for i in items),
                "failed": sum(not i["ok"] and i["status"] != "skipped" for i in items)}

    async def legacy_settings(self):
        """Best-effort legacy FOFA/Hunter view for the runtime config.

        The proxy, enterprise and ICP paths must never fail because an optional
        third-party credential envelope cannot be opened. Callers receive empty
        keys plus a structured ``credential_error`` and can keep working.
        """
        api = {"fofa_email": "", "fofa_key": "", "hunter_key": "", "credential_error": None}
        failures = []
        for source_id in ("fofa", "hunter"):
            _, _, values, credential_error = await self.load_safe(source_id)
            if credential_error is not None:
                failures.append(credential_error)
                continue
            if source_id == "fofa":
                api["fofa_email"] = values.get("email", "")
                api["fofa_key"] = values.get("api_key", "")
            else:
                api["hunter_key"] = values.get("api_key", "")
        if failures:
            api["credential_error"] = failures[0].as_dict()
        return api

    async def legacy_update(self, *, fofa_email, fofa_key=None, hunter_key=None):
        # Legacy empty strings explicitly clear keys; new PATCH rejects empty
        # secrets. Both interfaces write exactly the same encrypted row.
        for sid, key in (("fofa", fofa_key), ("hunter", hunter_key)):
            changes = {}
            if sid == "fofa":
                spec, row, values = await self.load(sid)
                if fofa_email:
                    changes["email"] = fofa_email
                elif "email" in values:
                    row["public_values"] = {k: v for k, v in row["public_values"].items() if k != "email"}
                    row["credential_revision"] += 1
                    if not await self.repo.save_subdomain_source_settings(row, row["revision"]):
                        raise SourceFailure("REVISION_CONFLICT", "配置已更新，请重试")
            if key == "":
                await self.clear(sid)
            elif key is not None:
                changes["api_key"] = key
            if changes:
                await self.patch(sid, {"credentials": changes, **({"enabled": True} if key else {})})
        return await self.legacy_settings()

    async def select(self, options, config=None):
        selection = options.get("source_selection") or {"mode": "all_enabled"}
        mode = selection.get("mode", "all_enabled")
        requested = selection.get("source_ids", []) if mode == "custom" else list(CATALOG)
        selected, skipped = [], []
        # Reuse the caller's single runtime read; the previous second call could
        # disagree with the config used to build the HTTP routes.
        config = config if config is not None else await self.repo.get_runtime_config()
        for sid in dict.fromkeys(requested):
            spec, row, values, credential_error = await self.load_safe(sid)
            if credential_error is not None:
                skipped.append({"source_id": sid,
                                "reason": credential_failure_reason(credential_error)})
                continue
            if spec.availability == "retired":
                if mode == "custom":
                    raise SourceFailure("SOURCE_RETIRED", "选定的数据源已退役")
                continue
            if mode == "free_only" and spec.auth_mode == "required":
                continue
            if not options.get("passive", True):
                continue
            if sid == "web_metadata" and options.get("checks", "dns_only") != "web_metadata":
                continue
            # Explicit checks opts into this collector, default remains off.
            if sid == "web_metadata" or mode == "custom":
                row["enabled"] = True
            view = self.view(spec, row, {} if mode == "free_only" else values, config)
            if view["eligible"]:
                selected.append(sid)
            elif mode == "custom" or row["enabled"]:
                skipped.append({"source_id": sid, "reason": view["blocked_reason"]})
        return selected, skipped
