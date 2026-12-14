from .catalog import CATALOG, get_spec
from .collectors import DNSCollector, HTTPCollector
from .base import SourceFailure


def get_collector(source_id):
    spec = get_spec(source_id)
    if spec.availability == "retired":
        raise SourceFailure("SOURCE_RETIRED", "该来源已退役，不能启用或派发")
    return DNSCollector(spec) if spec.network_transport == "system_dns" else HTTPCollector(spec)


def collectors():
    return {sid: get_collector(sid) for sid, spec in CATALOG.items() if spec.availability != "retired"}
