from cloudsentinel import detection, engine
from cloudsentinel.cli import main
from cloudsentinel.store import Store

from .conftest import SAMPLES


def chains(report):
    return [" > ".join(s["to"] for s in p["steps"]) for p in report["attack_paths"]]


def test_finds_escalation_chain_to_admin(report):
    assert "web-server > app-server-role > deploy-role > ops-admin-role > Account admin" in chains(report)


def test_private_database_is_reachable_through_the_web_server(report):
    assert "web-server > customers-db" in chains(report)


def test_best_fix_is_the_admin_role(report):
    best = report["remediations"][0]
    assert best["resource"] == "ops-admin-role"
    assert best["paths_broken"] >= 5


def test_closing_ssh_alone_breaks_nothing_while_https_stays_open(report):
    plan = next(p for p in report["remediations"] if p["resource"] == "web-sg")
    assert plan["paths_broken"] == 0


def test_analysis_does_not_mutate_the_snapshot(snapshot):
    import copy

    before = copy.deepcopy(snapshot)
    engine.analyze(snapshot)
    assert snapshot == before


def test_unreadable_setting_is_reported_as_gap(report):
    assert {"rule_id": "CS-S3-001", "resource_id": "arn:aws:s3:::acme-archive"} in report["coverage_gaps"]


def test_findings_are_sorted_by_risk(report):
    scores = [f["score"] for f in report["findings"]]
    assert scores == sorted(scores, reverse=True)


# -- Detection ----------------------------------------------------------------
def test_correlated_incident_is_raised(report):
    incident = next(a for a in report["alerts"] if a["rule_id"] == "INC-001")
    assert incident["actor"].endswith("role/app-server-role")
    assert incident["severity"] == "CRITICAL"
    assert incident["on_attack_path"]


def test_duplicate_events_alert_once(report):
    assert sum(a["rule_id"] == "DET-003" for a in report["alerts"]) == 1


def test_denied_burst_needs_the_threshold_inside_the_window():
    def denied(index, minute):
        return {"eventID": str(index), "eventTime": f"2026-01-01T00:{minute:02d}:00Z",
                "eventName": "ListUsers", "errorCode": "AccessDenied",
                "userIdentity": {"arn": "a"}}

    spread = [denied(i, i * 10) for i in range(5)]
    tight = [denied(i, i) for i in range(5)]
    assert detection.detect(spread) == []
    assert [a["rule_id"] for a in detection.detect(tight)] == ["DET-008"]


def test_failed_change_is_not_reported_as_a_change():
    event = {"eventTime": "2026-01-01T00:00:00Z", "eventName": "StopLogging",
             "errorCode": "AccessDenied", "userIdentity": {"arn": "a"}}
    assert detection.detect([event]) == []


# -- Drift and CI gate --------------------------------------------------------
def test_drift_tracks_new_and_resolved(tmp_path, snapshot):
    store = Store(tmp_path / "h.db")
    assert store.save(engine.analyze(snapshot))["first_scan"]

    for resource in snapshot["resources"]:
        if resource["name"] == "analyst":
            resource["config"]["mfa_enabled"] = True
    drift = store.save(engine.analyze(snapshot))
    assert len(drift["resolved"]) == 1 and drift["new"] == []
    assert len(store.history("111122223333")) == 2


def test_losing_visibility_does_not_count_as_resolved(tmp_path, snapshot):
    store = Store(tmp_path / "h.db")
    store.save(engine.analyze(snapshot))
    for resource in snapshot["resources"]:
        if resource["name"] == "analyst":
            del resource["config"]["mfa_enabled"]
    assert store.save(engine.analyze(snapshot))["resolved"] == []


def test_ci_gate_exit_code(capsys):
    path = str(SAMPLES / "environment.json")
    assert main(["scan", "--snapshot", path, "--fail-on", "critical"]) == 2
    assert main(["scan", "--snapshot", path]) == 0
    assert main(["scan", "--snapshot", "missing.json"]) == 1
