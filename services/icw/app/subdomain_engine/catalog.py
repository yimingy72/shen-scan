"""2026-12 audited fixed catalog; retired entries can never be dispatched."""
import json
from pathlib import Path

from .base import CollectorSpec, SourceFailure

CATALOG_VERSION = "2026.12.7"
GROUPS = [{"id": key, "label": label} for key, label in (
    ("certificates", "证书透明度"), ("datasets", "被动 DNS 与公开数据集"),
    ("intelligence", "威胁情报"), ("search", "空间测绘与搜索"),
    ("check", "DNS 与站点轻探"), ("brute", "本地 DNS 字典"),
)]
CATALOG = {}
for _row in json.loads(Path(__file__).with_name("catalog.json").read_text()):
    _row["credential_fields"] = tuple(_row.get("credential_fields", []))
    _row["allowed_proxy_modes"] = tuple(_row["allowed_proxy_modes"])
    CATALOG[_row["id"]] = CollectorSpec(**_row)


def get_spec(source_id: str) -> CollectorSpec:
    if source_id not in CATALOG:
        raise SourceFailure("SOURCE_NOT_FOUND", "数据源不存在")
    return CATALOG[source_id]
