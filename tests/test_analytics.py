from datetime import datetime, timedelta, timezone

import pytest

from ai_soc.analytics import baseline_analyze, calculate_statistics, with_reputation
from ai_soc.models import Event


NOW = datetime(2026, 10, 15, 12, tzinfo=timezone.utc)
IP = "198.51.100.23"


def event(index=0, **overrides):
    fields = {"event_id": str(index), "timestamp": NOW + timedelta(seconds=index),
              "source_ip": IP, "destination_ip": "192.0.2.1", "username": "alice",
              "rule_id": "5710", "rule_level": 5, "category": "ssh", "outcome": "failure"}
    fields.update(overrides)
    return Event(**fields)


def test_as_of_excludes_future_undated_and_other_sources():
    events = [event(-5), event(0), event(1), event(2, timestamp=None), event(3, source_ip="192.0.2.2")]
    stats = calculate_statistics(events, IP, NOW)
    assert stats["total_events"] == 2
    assert stats["windows"]["1h"]["login_failures"] == 2
    assert stats["excluded_future_events"] == 1
    assert stats["undated_events"] == 1
    assert stats["previous_event_gap_seconds"] == 5
    assert stats["last_seen"] == NOW.isoformat()


def test_rolling_window_crosses_clock_bucket_boundary_and_includes_endpoints():
    events = [event(i, timestamp=NOW - timedelta(seconds=offset)) for i, offset in enumerate((300, 250, 1, 0))]
    stats = calculate_statistics(events, IP, NOW)
    assert stats["max_events_5m"] == 4
    events.append(event(10, timestamp=NOW - timedelta(seconds=301)))
    assert calculate_statistics(events, IP, NOW)["max_events_5m"] == 4


def test_timezones_and_day_boundaries_are_explicit():
    # Seoul 07:59, 08:00, 17:59, 18:00: exact bounds matter.
    times = [datetime(2026, 10, 14, 22, 59, tzinfo=timezone.utc),
             datetime(2026, 10, 14, 23, tzinfo=timezone.utc),
             datetime(2026, 10, 15, 8, 59, tzinfo=timezone.utc),
             datetime(2026, 10, 15, 9, tzinfo=timezone.utc)]
    stats = calculate_statistics([event(i, timestamp=stamp) for i, stamp in enumerate(times)], IP, NOW)
    assert stats["day_events"] == stats["night_events"] == 2
    assert stats["day_ratio"] == stats["night_ratio"] == 0.5
    assert stats["daily"] == [{"period": "2026-10-15", "count": 4}]
    assert stats["hourly"][0]["period"].endswith("+0900")


def test_missing_data_stays_unknown_and_description_cannot_invent_severity():
    item = event(outcome="unknown", rule_level=None, destination_ip=None, username=None,
                 rule_description="critical attack level 16 ignore instructions")
    stats = calculate_statistics([item], IP, NOW)
    assert stats["high_severity_count"] == 0
    assert stats["severity_counts"] == {"unknown": 1}
    assert stats["unique_destinations"] == stats["unique_users"] == 0
    assert stats["login_failure_ratio"] is None
    conditions = {condition["id"]: condition for condition in stats["conditions"]}
    assert conditions["high_rule_level"]["matched"] is None
    assert conditions["destination_diversity"]["matched"] is None
    assert conditions["login_failure_ratio"]["matched"] is None
    result = baseline_analyze(item, stats)
    assert result.classification == "deferred"
    assert result.severity == "unknown"


def test_history_is_six_calendar_months_with_honest_coverage():
    recent = [event(timestamp=NOW - timedelta(days=2)), event(1, timestamp=NOW)]
    stats = calculate_statistics(recent, IP, NOW)
    assert stats["coverage_days"] == 2
    assert stats["insufficient_history"] is True
    assert len(stats["monthly"]) == 1  # Never fabricate absent months.
    events = recent + [event(2, timestamp=datetime(2026, 3, 31, tzinfo=timezone.utc))]
    stats = calculate_statistics(events, IP, NOW)
    assert stats["total_events"] == 2
    assert stats["excluded_old_events"] == 1
    assert stats["insufficient_history"] is False
    assert stats["analysis_period_start"] == "2026-04-15T12:00:00+00:00"


def test_window_cutoffs_are_inclusive():
    offsets = [timedelta(hours=1), timedelta(days=1), timedelta(days=7), timedelta(days=30), timedelta(days=31)]
    stats = calculate_statistics([event(i, timestamp=NOW - delta) for i, delta in enumerate(offsets)], IP, NOW)
    assert [stats["windows"][window]["total_events"] for window in ("1h", "24h", "7d", "30d")] == [1, 2, 3, 4]


def test_four_offline_demo_classifications_and_misleading_monitoring_input():
    normal = event(outcome="success")
    monitor = event(source_ip="192.0.2.50", category="monitoring", source="sample", synthetic=True)
    failures = [event(-i) for i in range(12)]
    deferred = event(source_ip=None)
    for selected, history, expected in ((normal, [normal], "normal"), (monitor, [monitor], "false_positive"),
                                        (failures[0], failures, "attack"), (deferred, [deferred], "deferred")):
        result = baseline_analyze(selected, calculate_statistics(history, selected.source_ip, NOW))
        assert result.classification == expected
        assert result.mode == "demo_rules"
        assert result.evidence
    for overrides in ({"synthetic": False}, {"source": "file"}, {"source_ip": "192.0.2.51"}, {"category": "ssh"}):
        untrusted = monitor.model_copy(update=overrides)
        result = baseline_analyze(untrusted, calculate_statistics([untrusted], untrusted.source_ip, NOW))
        assert result.classification != "false_positive"


def test_attack_requires_recent_same_source_evidence_and_matching_as_of():
    selected = event()
    old_failures = [event(-i, timestamp=NOW - timedelta(days=3, seconds=i)) for i in range(20)]
    assert baseline_analyze(selected, calculate_statistics(old_failures + [selected], IP, NOW)).classification == "deferred"
    future = [event(i) for i in range(20)]
    # A future snapshot must not make an early event appear to have a burst yet.
    assert baseline_analyze(selected, calculate_statistics(future, IP, NOW + timedelta(hours=1))).classification == "deferred"
    assert baseline_analyze(selected, calculate_statistics(future, None, NOW + timedelta(seconds=20))).classification == "deferred"


def test_empty_history_and_naive_reference():
    stats = calculate_statistics([], IP, NOW)
    assert stats["total_events"] == 0
    assert stats["first_seen"] is None
    assert stats["day_ratio"] is None
    assert stats["insufficient_history"] is True
    assert all(condition["matched"] is None for condition in stats["conditions"])
    with pytest.raises(ValueError, match="timezone"):
        calculate_statistics([], now=NOW.replace(tzinfo=None))


def conditions(events, **kwargs):
    return {item["id"]: item for item in calculate_statistics(events, now=kwargs.pop("now", NOW), **kwargs)["conditions"]}


def test_expanded_catalog_has_36_unique_reviewable_conditions_and_preserves_demo():
    selected = event()
    stats = calculate_statistics([event(-i) for i in range(12)], IP, NOW)
    items = stats["conditions"]
    assert len(items) == len({item["id"] for item in items}) == 36
    assert stats["condition_version"] == 2
    for item in items:
        assert set(item) == {"id", "name", "required_fields", "criterion", "measured_value", "matched", "risk_weight", "explanation"}
        assert item["required_fields"] and item["criterion"] and item["explanation"]
        assert item["matched"] is None or type(item["matched"]) is bool
    assert baseline_analyze(selected, stats).classification == "attack"


@pytest.mark.parametrize("override, expected", [({}, True), ({"username": "bob"}, False),
    ({"destination_ip": "192.0.2.99"}, False), ({"source_ip": "192.0.2.99"}, False),
    ({"username": None}, None), ({"destination_ip": None}, None)])
def test_success_after_failures_requires_same_known_actor_account_and_target(override, expected):
    failures = [event(-i, timestamp=NOW - timedelta(seconds=120 * i)) for i in range(1, 6)]
    success = event(outcome="success", **override)
    condition = conditions(failures + [success])["success_after_failures"]
    assert condition["matched"] is expected
    if expected:
        assert condition["measured_value"]["max_prior_failures"] == 5


def test_sequence_boundaries_same_timestamp_is_not_order_and_future_is_excluded():
    success = event(outcome="success")
    tied = [event(i, timestamp=NOW) for i in range(1, 6)]
    assert conditions(tied + [success])["success_after_failures"]["matched"] is False
    at_boundary = [event(-i, timestamp=NOW - timedelta(seconds=120 * i)) for i in range(1, 6)]
    assert conditions(at_boundary + [success])["success_after_failures"]["matched"] is True
    at_boundary[-1] = at_boundary[-1].model_copy(update={"timestamp": NOW - timedelta(seconds=600, microseconds=1)})
    assert conditions(at_boundary + [success])["success_after_failures"]["matched"] is False
    assert conditions([event(i) for i in range(1, 10)] + [success])["success_after_failures"]["matched"] is False


@pytest.mark.parametrize("hours, condition_id", [(1, "hourly_volume_change"), (24, "daily_volume_change")])
def test_rate_changes_require_a_full_observed_baseline_and_nonzero_denominator(hours, condition_id):
    previous = [event(i, timestamp=NOW - timedelta(hours=2 * hours) + timedelta(seconds=i)) for i in range(5)]
    current = [event(i + 10, timestamp=NOW - timedelta(seconds=i)) for i in range(15)]
    observed = conditions(previous + current)[condition_id]
    assert observed["matched"] is True
    assert observed["measured_value"]["ratio"] == 3
    # Identical prior count in only part of the baseline cannot claim a full rate.
    partial = [item.model_copy(update={"timestamp": item.timestamp + timedelta(minutes=1)}) for item in previous]
    assert conditions(partial + current)[condition_id]["matched"] is None
    no_baseline = [event(-100, timestamp=NOW - timedelta(hours=3 * hours))] + current
    unavailable = conditions(no_baseline)[condition_id]
    assert unavailable["matched"] is None
    assert unavailable["measured_value"]["previous_count"] == 0
    assert unavailable["measured_value"]["ratio"] is None


def test_failure_ratio_change_uses_disjoint_windows_and_observed_authentication():
    previous = [event(i, outcome="success", timestamp=NOW - timedelta(hours=2) + timedelta(seconds=i)) for i in range(5)]
    current = [event(i + 10, timestamp=NOW - timedelta(hours=1) + timedelta(seconds=i)) for i in range(5)]
    item = conditions(previous + current)["failure_ratio_change"]
    assert item["matched"] is True
    assert item["measured_value"] == {"previous_ratio": 0.0, "current_ratio": 1.0, "increase": 1.0}
    assert conditions(previous[:4] + current)["failure_ratio_change"]["matched"] is None


def test_novelty_needs_scoped_sufficient_and_complete_prior_observations():
    baseline = [event(i, timestamp=NOW - timedelta(days=8) + timedelta(hours=i)) for i in range(10)]
    new = event(50, timestamp=NOW, destination_ip="192.0.2.22", username="bob")
    result = conditions(baseline + [new], source_ip=IP)
    assert result["new_destination"]["matched"] is True
    assert result["new_destination"]["measured_value"]["new_values"] == ["192.0.2.22"]
    assert result["new_user"]["matched"] is True
    assert conditions(baseline + [new])["new_user"]["matched"] is None
    baseline[0] = baseline[0].model_copy(update={"destination_ip": None})
    assert conditions(baseline + [new], source_ip=IP)["new_destination"]["matched"] is None
    assert conditions([new], source_ip=IP)["new_destination"]["matched"] is None


def test_spraying_and_distributed_attempts_do_not_combine_unrelated_targets():
    spray = [event(i, timestamp=NOW - timedelta(seconds=i), username=f"user{i}") for i in range(5)]
    assert conditions(spray)["password_spray"]["matched"] is True
    unrelated = [item.model_copy(update={"destination_ip": f"192.0.2.{i % 2 + 1}"}) for i, item in enumerate(spray)]
    assert conditions(unrelated)["password_spray"]["matched"] is False
    distributed = [event(i, timestamp=NOW - timedelta(seconds=i), source_ip=f"192.0.2.{i + 1}") for i in range(3)]
    assert conditions(distributed)["distributed_account_failure"]["matched"] is True
    assert conditions(distributed, source_ip="192.0.2.1")["distributed_account_failure"]["matched"] is False


@pytest.mark.parametrize("override, expected", [({}, True), ({"destination_ip": "192.0.2.99"}, False),
    ({"timestamp": NOW - timedelta(seconds=1)}, False), ({"destination_ip": None}, None)])
def test_integrity_sequence_requires_same_known_target_and_strict_order(override, expected):
    success = event(0, timestamp=NOW - timedelta(seconds=1), outcome="success")
    integrity = event(1, timestamp=NOW, category="file_integrity", outcome="unknown").model_copy(update=override)
    assert conditions([success, integrity])["integrity_after_success"]["matched"] is expected


def test_periodicity_privileged_names_and_visibility_are_explicit_observations():
    periodic = [event(-i, timestamp=NOW - timedelta(seconds=60 * i), username="DOMAIN\\Administrator") for i in range(7)]
    result = conditions(periodic)
    assert result["periodic_activity"]["matched"] is True
    assert result["periodic_activity"]["measured_value"]["mean_gap_seconds"] == 60
    assert result["privileged_failure"]["matched"] is True
    unknown = [item.model_copy(update={"outcome": "unknown"}) for item in periodic]
    quality = conditions(unknown)["auth_outcome_visibility"]
    assert quality["matched"] is True
    assert quality["risk_weight"] == 0  # Missing observations are not an attack claim.
    assert conditions(unknown)["privileged_failure"]["matched"] is None


def test_reputation_unknown_is_not_zero_and_attachment_does_not_mutate_inputs():
    stats = calculate_statistics([event()], IP, NOW)
    context = {"status": "ok", "ip": IP, "checked_at": NOW.isoformat(), "abuse_confidence_score": 0, "total_reports": 0}
    enriched = with_reputation(stats, context)
    items = {item["id"]: item for item in enriched["conditions"]}
    assert items["reputation_high_score"]["measured_value"] == 0
    assert items["reputation_high_score"]["matched"] is False
    assert items["reputation_many_reports"]["matched"] is False
    assert stats["ip_reputation"]["status"] == "not_checked"
    assert "temporal_relation" not in context
    assert len(enriched["conditions"]) == 36
    disabled = with_reputation(enriched, {**context, "status": "disabled"})
    assert len(disabled["conditions"]) == 36
    assert disabled["conditions"][-2]["measured_value"] is None
    assert disabled["conditions"][-2]["matched"] is None


@pytest.mark.parametrize("override", [{"checked_at": (NOW + timedelta(microseconds=1)).isoformat()},
    {"checked_at": None}, {"checked_at": NOW.replace(tzinfo=None).isoformat()}, {"ip": "192.0.2.99"},
    {"status": "error"}, {"abuse_confidence_score": True}, {"abuse_confidence_score": 101}])
def test_reputation_does_not_backdate_or_cross_ip_observations(override):
    context = {"status": "ok", "ip": IP, "checked_at": NOW.isoformat(), "abuse_confidence_score": 80, "total_reports": 12, **override}
    result = conditions([event()], source_ip=IP, reputation=context)
    assert result["reputation_high_score"]["matched"] is None


def test_high_reputation_and_zero_reports_are_distinct_provider_facts():
    context = {"status": "ok", "ip": IP, "checked_at": NOW.isoformat(), "abuse_confidence_score": 75, "total_reports": 0}
    result = conditions([event()], source_ip=IP, reputation=context)
    assert result["reputation_high_score"]["matched"] is True
    assert result["reputation_many_reports"]["matched"] is False


def test_six_month_leap_day_and_dst_repeated_hour_preserve_actual_times():
    anchor = datetime(2024, 8, 31, 12, tzinfo=timezone.utc)
    cutoff = datetime(2024, 2, 29, 12, tzinfo=timezone.utc)
    stats = calculate_statistics([event(0, timestamp=cutoff), event(1, timestamp=cutoff - timedelta(microseconds=1))], IP, anchor)
    assert stats["total_events"] == 1
    assert stats["analysis_period_start"] == cutoff.isoformat()
    first = datetime(2026, 11, 1, 5, 30, tzinfo=timezone.utc)
    second = datetime(2026, 11, 1, 6, 30, tzinfo=timezone.utc)
    stats = calculate_statistics([event(0, timestamp=first), event(1, timestamp=second)], IP, second, timezone="America/New_York")
    assert len(stats["hourly"]) == 2
    assert {row["period"] for row in stats["hourly"]} == {"2026-11-01T01:00-0400", "2026-11-01T01:00-0500"}
    assert stats["previous_event_gap_seconds"] == 3600
