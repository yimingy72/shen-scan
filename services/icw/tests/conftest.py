"""Shared test isolation.

Unit tests never probe the network. Lane liveness probes are opted into by
the tests that need them (see ``test_icp_fast_failover.py``); everywhere else
the setting is off so fake proxy hosts are not quarantined by a real probe.
"""
import pytest

from app.settings import settings


@pytest.fixture(autouse=True)
def _disable_live_icp_egress_probes(monkeypatch):
    monkeypatch.setattr(settings, "icp_probe_enabled", False, raising=False)
    # Unit fixtures must never open a real CONNECT to beian.miit.gov.cn. Tests
    # that exercise the independent mainland branch opt in and stub the probe.
    monkeypatch.setattr(settings, "proxy_probe_domestic_fallback", False, raising=False)
