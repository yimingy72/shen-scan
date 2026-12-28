from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.settings import Settings


def test_icp_lane_throttle_defaults(monkeypatch):
    for name in (
        "ICP_PROXY_REQUEST_LIMIT",
        "ICP_PROXY_REQUEST_GAP_SECONDS",
        "ICP_BATCH_PAUSE_SECONDS",
    ):
        monkeypatch.delenv(name, raising=False)
    configured = Settings(_env_file=None)
    assert configured.icp_proxy_request_limit == 5
    assert configured.icp_proxy_request_gap_seconds == 1.0
    assert configured.icp_batch_pause_seconds == 8.0


def test_icp_cooldown_requeue_budget_defaults_to_three(monkeypatch):
    monkeypatch.delenv("ICP_COOLDOWN_MAX_REQUEUES", raising=False)
    configured = Settings(_env_file=None)
    assert configured.icp_cooldown_max_requeues == 3
    assert Settings(_env_file=None, icp_cooldown_max_requeues=0).icp_cooldown_max_requeues == 0
    with pytest.raises(ValidationError):
        Settings(_env_file=None, icp_cooldown_max_requeues=11)


def test_hunter_source_daily_max_points_defaults_and_bounds(monkeypatch):
    monkeypatch.delenv("HUNTER_SOURCE_DAILY_MAX_POINTS", raising=False)
    # 0 keeps automatic source billing off; the operator ceiling is 500.
    assert Settings(_env_file=None).hunter_source_daily_max_points == 0
    assert Settings(_env_file=None, hunter_source_daily_max_points=0).hunter_source_daily_max_points == 0
    assert Settings(_env_file=None, hunter_source_daily_max_points=500).hunter_source_daily_max_points == 500
    monkeypatch.setenv("HUNTER_SOURCE_DAILY_MAX_POINTS", "500")
    assert Settings(_env_file=None).hunter_source_daily_max_points == 500
    for value in (-1, 501):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, hunter_source_daily_max_points=value)


def test_hunter_egress_mode_defaults_to_proxy(monkeypatch):
    monkeypatch.delenv("HUNTER_EGRESS_MODE", raising=False)
    assert Settings(_env_file=None).hunter_egress_mode == "proxy"
    monkeypatch.setenv("HUNTER_EGRESS_MODE", "direct")
    assert Settings(_env_file=None).hunter_egress_mode == "direct"
    with pytest.raises(ValidationError):
        Settings(_env_file=None, hunter_egress_mode="auto")


def test_proxy_disable_after_failures_defaults_and_bounds(monkeypatch):
    monkeypatch.delenv("PROXY_DISABLE_AFTER_FAILURES", raising=False)
    assert Settings(_env_file=None).proxy_disable_after_failures == 5
    monkeypatch.setenv("PROXY_DISABLE_AFTER_FAILURES", "1")
    assert Settings(_env_file=None).proxy_disable_after_failures == 1
    monkeypatch.setenv("PROXY_DISABLE_AFTER_FAILURES", "20")
    assert Settings(_env_file=None).proxy_disable_after_failures == 20
    with pytest.raises(ValidationError):
        Settings(_env_file=None, proxy_disable_after_failures=0)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, proxy_disable_after_failures=21)


def test_icp_lane_throttle_reads_environment(monkeypatch):
    monkeypatch.setenv("ICP_PROXY_REQUEST_LIMIT", "9")
    monkeypatch.setenv("ICP_PROXY_REQUEST_GAP_SECONDS", "1.25")
    monkeypatch.setenv("ICP_BATCH_PAUSE_SECONDS", "15")
    configured = Settings(_env_file=None)
    assert configured.icp_proxy_request_limit == 9
    assert configured.icp_proxy_request_gap_seconds == 1.25
    assert configured.icp_batch_pause_seconds == 15.0


def test_icp_lane_throttle_accepts_inclusive_bounds():
    configured = Settings(
        _env_file=None,
        icp_proxy_request_limit=1,
        icp_proxy_request_gap_seconds=0.05,
        icp_batch_pause_seconds=0.5,
    )
    assert configured.icp_proxy_request_limit == 1
    assert configured.icp_proxy_request_gap_seconds == 0.05
    assert configured.icp_batch_pause_seconds == 0.5

    configured = Settings(
        _env_file=None,
        icp_proxy_request_limit=50,
        icp_proxy_request_gap_seconds=10.0,
        icp_batch_pause_seconds=120.0,
    )
    assert configured.icp_proxy_request_limit == 50
    assert configured.icp_proxy_request_gap_seconds == 10.0
    assert configured.icp_batch_pause_seconds == 120.0


@pytest.mark.parametrize(
    "field,value",
    [
        ("icp_proxy_request_limit", 0),
        ("icp_proxy_request_limit", 51),
        ("icp_proxy_request_gap_seconds", 0.04),
        ("icp_proxy_request_gap_seconds", 10.01),
        ("icp_batch_pause_seconds", 0.49),
        ("icp_batch_pause_seconds", 120.01),
    ],
)
def test_icp_lane_throttle_rejects_out_of_range(field, value):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **{field: value})


def test_tianyancha_guard_defaults_and_bounds(monkeypatch):
    for name in (
        "TIANYANCHA_MAX_PAGES",
        "TIANYANCHA_INVEST_MAX_PER_MINUTE",
        "TIANYANCHA_INVEST_BUDGET_PER_MINUTE",
        "TIANYANCHA_INVEST_QUOTA_RETRIES",
    ):
        monkeypatch.delenv(name, raising=False)
    configured = Settings(_env_file=None)
    assert configured.tianyancha_max_pages == 50
    assert configured.tianyancha_invest_max_per_minute == 60
    assert configured.tianyancha_invest_budget_per_minute == 50
    assert configured.tianyancha_invest_quota_retries == 3
    assert Settings(_env_file=None, tianyancha_max_pages=1).tianyancha_max_pages == 1
    assert Settings(_env_file=None, tianyancha_invest_quota_retries=1).tianyancha_invest_quota_retries == 1
    assert Settings(_env_file=None, tianyancha_invest_quota_retries=10).tianyancha_invest_quota_retries == 10
    for field, value in (
        ("tianyancha_max_pages", 0),
        ("tianyancha_max_pages", 501),
        ("tianyancha_invest_max_per_minute", 0),
        ("tianyancha_invest_max_per_minute", 61),
        ("tianyancha_invest_budget_per_minute", 0),
        ("tianyancha_invest_budget_per_minute", 61),
        ("tianyancha_invest_quota_retries", 0),
        ("tianyancha_invest_quota_retries", 11),
    ):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, **{field: value})


def test_icp_egress_health_defaults(monkeypatch):
    for name in (
        "ICP_EGRESS_FAILURE_THRESHOLD",
        "ICP_EGRESS_PROBE_FIRST_SECONDS",
        "ICP_EGRESS_RECOVERY_SECONDS",
        "ICP_EGRESS_SUCCESS_THRESHOLD",
        "ICP_EGRESS_FAILURE_DECAY_SECONDS",
        "ICP_PROBE_ENABLED",
        "ICP_PROBE_CONNECT_TIMEOUT_SECONDS",
        "ICP_PROBE_HTTP_TIMEOUT_SECONDS",
    ):
        monkeypatch.delenv(name, raising=False)
    configured = Settings(_env_file=None)
    assert configured.icp_egress_failure_threshold == 3
    assert configured.icp_egress_probe_first_seconds == 60.0
    assert configured.icp_egress_recovery_seconds == 600.0
    assert configured.icp_egress_success_threshold == 2
    # Failure counts expire so a previous run's leftovers cannot kill an exit.
    assert configured.icp_egress_failure_decay_seconds == 300.0
    assert configured.icp_probe_enabled is True
    assert configured.icp_probe_connect_timeout_seconds == 3.0
    assert configured.icp_probe_http_timeout_seconds == 8.0


def test_icp_egress_health_reads_environment(monkeypatch):
    monkeypatch.setenv("ICP_EGRESS_FAILURE_THRESHOLD", "4")
    monkeypatch.setenv("ICP_EGRESS_PROBE_FIRST_SECONDS", "45")
    monkeypatch.setenv("ICP_EGRESS_RECOVERY_SECONDS", "900")
    monkeypatch.setenv("ICP_EGRESS_SUCCESS_THRESHOLD", "3")
    monkeypatch.setenv("ICP_EGRESS_FAILURE_DECAY_SECONDS", "120")
    monkeypatch.setenv("ICP_PROBE_ENABLED", "false")
    monkeypatch.setenv("ICP_PROBE_CONNECT_TIMEOUT_SECONDS", "5")
    monkeypatch.setenv("ICP_PROBE_HTTP_TIMEOUT_SECONDS", "12")
    configured = Settings(_env_file=None)
    assert configured.icp_egress_failure_threshold == 4
    assert configured.icp_egress_probe_first_seconds == 45.0
    assert configured.icp_egress_recovery_seconds == 900.0
    assert configured.icp_egress_success_threshold == 3
    assert configured.icp_egress_failure_decay_seconds == 120.0
    assert configured.icp_probe_enabled is False
    assert configured.icp_probe_connect_timeout_seconds == 5.0
    assert configured.icp_probe_http_timeout_seconds == 12.0


def test_icp_egress_health_accepts_inclusive_bounds():
    configured = Settings(
        _env_file=None,
        icp_egress_failure_threshold=1,
        icp_egress_probe_first_seconds=10.0,
        icp_egress_recovery_seconds=30.0,
        icp_egress_success_threshold=1,
        icp_egress_failure_decay_seconds=30.0,
        icp_probe_connect_timeout_seconds=1.0,
        icp_probe_http_timeout_seconds=1.0,
    )
    assert configured.icp_egress_failure_threshold == 1
    assert configured.icp_egress_failure_decay_seconds == 30.0
    assert configured.icp_egress_probe_first_seconds == 10.0
    assert configured.icp_probe_connect_timeout_seconds == 1.0

    configured = Settings(
        _env_file=None,
        icp_egress_failure_threshold=10,
        icp_egress_probe_first_seconds=600.0,
        icp_egress_recovery_seconds=3600.0,
        icp_egress_success_threshold=5,
        icp_egress_failure_decay_seconds=3600.0,
        icp_probe_connect_timeout_seconds=15.0,
        icp_probe_http_timeout_seconds=60.0,
    )
    assert configured.icp_egress_failure_threshold == 10
    assert configured.icp_egress_failure_decay_seconds == 3600.0
    assert configured.icp_egress_probe_first_seconds == 600.0
    assert configured.icp_probe_http_timeout_seconds == 60.0


@pytest.mark.parametrize(
    "field,value",
    [
        ("icp_egress_failure_threshold", 0),
        ("icp_egress_failure_threshold", 11),
        ("icp_egress_probe_first_seconds", 9.9),
        ("icp_egress_probe_first_seconds", 600.1),
        ("icp_egress_recovery_seconds", 29.9),
        ("icp_egress_recovery_seconds", 3600.1),
        ("icp_egress_success_threshold", 0),
        ("icp_egress_success_threshold", 6),
        ("icp_egress_failure_decay_seconds", 29.9),
        ("icp_egress_failure_decay_seconds", 3600.1),
        ("icp_probe_connect_timeout_seconds", 0.9),
        ("icp_probe_connect_timeout_seconds", 15.1),
        ("icp_probe_http_timeout_seconds", 0.9),
        ("icp_probe_http_timeout_seconds", 60.1),
    ],
)
def test_icp_egress_health_rejects_out_of_range(field, value):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **{field: value})


def test_icp_probe_concurrency_default_and_bounds(monkeypatch):
    monkeypatch.delenv("ICP_PROBE_CONCURRENCY", raising=False)
    assert Settings(_env_file=None).icp_probe_concurrency == 20
    assert Settings(_env_file=None, icp_probe_concurrency=1).icp_probe_concurrency == 1
    assert Settings(_env_file=None, icp_probe_concurrency=64).icp_probe_concurrency == 64
    for value in (0, 65):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, icp_probe_concurrency=value)


def test_icp_retry_rounds_default_and_bounds(monkeypatch):
    monkeypatch.delenv("ICP_COMPANY_RETRY_ROUNDS", raising=False)
    assert Settings(_env_file=None).icp_company_retry_rounds == 1
    assert Settings(_env_file=None, icp_company_retry_rounds=0).icp_company_retry_rounds == 0
    assert Settings(_env_file=None, icp_company_retry_rounds=3).icp_company_retry_rounds == 3
    for value in (-1, 4):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, icp_company_retry_rounds=value)


def test_icp_company_retry_bounds():
    assert Settings(_env_file=None).icp_company_max_attempts == 2
    assert Settings(_env_file=None).icp_company_retry_backoff_seconds == 0.5
    assert Settings(_env_file=None).icp_proxy_concurrency_per_node == 1
    for field, value in (
        ("icp_company_max_attempts", 0),
        ("icp_company_max_attempts", 11),
        ("icp_company_retry_backoff_seconds", -0.01),
        ("icp_company_retry_backoff_seconds", 60.01),
        ("icp_proxy_concurrency_per_node", 0),
        ("icp_proxy_concurrency_per_node", 9),
    ):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, **{field: value})


def test_icp_adaptive_lane_defaults_and_env(monkeypatch):
    for name in (
        "ICP_LANE_ADAPTIVE",
        "ICP_LANE_COLD_RATIO_HIGH",
        "ICP_LANE_COLD_RATIO_LOW",
        "ICP_LANE_ADJUST_INTERVAL_SECONDS",
        "ICP_LANE_WINDOW",
    ):
        monkeypatch.delenv(name, raising=False)
    configured = Settings(_env_file=None)
    assert configured.icp_lane_adaptive is True
    assert configured.icp_lane_cold_ratio_high == 0.30
    assert configured.icp_lane_cold_ratio_low == 0.10
    assert configured.icp_lane_adjust_interval_seconds == 30.0
    assert configured.icp_lane_window == 50

    monkeypatch.setenv("ICP_LANE_ADAPTIVE", "false")
    monkeypatch.setenv("ICP_LANE_COLD_RATIO_HIGH", "0.45")
    monkeypatch.setenv("ICP_LANE_COLD_RATIO_LOW", "0.05")
    monkeypatch.setenv("ICP_LANE_ADJUST_INTERVAL_SECONDS", "60")
    monkeypatch.setenv("ICP_LANE_WINDOW", "120")
    configured = Settings(_env_file=None)
    assert configured.icp_lane_adaptive is False
    assert configured.icp_lane_cold_ratio_high == 0.45
    assert configured.icp_lane_cold_ratio_low == 0.05
    assert configured.icp_lane_adjust_interval_seconds == 60.0
    assert configured.icp_lane_window == 120


def test_icp_adaptive_lane_accepts_inclusive_bounds():
    configured = Settings(
        _env_file=None,
        icp_lane_cold_ratio_high=0.05,
        icp_lane_cold_ratio_low=0.01,
        icp_lane_adjust_interval_seconds=5.0,
        icp_lane_window=10,
    )
    assert configured.icp_lane_cold_ratio_high == 0.05
    assert configured.icp_lane_cold_ratio_low == 0.01
    assert configured.icp_lane_adjust_interval_seconds == 5.0
    assert configured.icp_lane_window == 10

    configured = Settings(
        _env_file=None,
        icp_lane_cold_ratio_high=0.9,
        icp_lane_cold_ratio_low=0.5,
        icp_lane_adjust_interval_seconds=300.0,
        icp_lane_window=500,
    )
    assert configured.icp_lane_cold_ratio_high == 0.9
    assert configured.icp_lane_cold_ratio_low == 0.5
    assert configured.icp_lane_adjust_interval_seconds == 300.0
    assert configured.icp_lane_window == 500


@pytest.mark.parametrize(
    "field,value",
    [
        ("icp_lane_cold_ratio_high", 0.04),
        ("icp_lane_cold_ratio_high", 0.91),
        ("icp_lane_cold_ratio_low", 0.0),
        ("icp_lane_cold_ratio_low", 0.51),
        ("icp_lane_adjust_interval_seconds", 4.9),
        ("icp_lane_adjust_interval_seconds", 300.1),
        ("icp_lane_window", 9),
        ("icp_lane_window", 501),
    ],
)
def test_icp_adaptive_lane_rejects_out_of_range(field, value):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **{field: value})


def test_icp_convergence_and_timeout_settings_defaults_and_bounds(monkeypatch):
    for name in (
        "ICP_PAGE_TIMEOUT_SECONDS",
        "ICP_WARMUP_CONCURRENCY",
        "ICP_RECENT_PROBE_SKIP_SECONDS",
        "ICP_CONVERGENCE_MAX_ROUNDS",
        "ICP_CONVERGENCE_ZERO_PROGRESS_ROUNDS",
        "ICP_CONVERGENCE_MAX_SECONDS",
        "ICP_ROUTE_WAIT_TIMEOUT_SECONDS",
    ):
        monkeypatch.delenv(name, raising=False)
    configured = Settings(_env_file=None)
    assert configured.icp_page_timeout_seconds == 45.0
    assert configured.icp_warmup_concurrency == 16
    assert configured.icp_recent_probe_skip_seconds == 900
    assert configured.icp_convergence_max_rounds == 15
    assert configured.icp_convergence_zero_progress_rounds == 3
    assert configured.icp_convergence_max_seconds == 1800.0
    assert configured.icp_route_wait_timeout_seconds == 120.0
    assert Settings(_env_file=None, icp_recent_probe_skip_seconds=0).icp_recent_probe_skip_seconds == 0

    for bad_field, bad_val in (
        ("icp_recent_probe_skip_seconds", -1),
        ("icp_recent_probe_skip_seconds", 86401),
        ("icp_convergence_max_rounds", 0),
        ("icp_convergence_max_rounds", 51),
        ("icp_convergence_zero_progress_rounds", 0),
        ("icp_convergence_zero_progress_rounds", 11),
        ("icp_convergence_max_seconds", 9.0),
        ("icp_route_wait_timeout_seconds", 4.0),
    ):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, **{bad_field: bad_val})
