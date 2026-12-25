"""quotasift tests: policy coverage, shared buckets, effective quota, exit gate."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from quotasift import audit_data, audit_file, passes, render_json, render_text  # noqa: E402


def config(policies=None, endpoints=None):
    return {
        "policies": policies if policies is not None else [
            {"name": "read", "tenant": "acme", "limit": 100, "burst": 100, "methods": ["GET"]}],
        "endpoints": endpoints if endpoints is not None else [
            {"path": "/health", "method": "GET", "tenant": "acme", "write": False}],
    }


def test_clean_config():
    report = audit_data(config())
    assert not report.findings
    assert report.effective["acme:GET"] == 100


def test_write_endpoint_without_policy():
    report = audit_data(config(endpoints=[{"path": "/orders", "method": "POST", "tenant": "acme", "write": True}]))
    rules = {f.rule for f in report.findings}
    assert {"QS001", "QS005"} <= rules


def test_shared_bucket():
    report = audit_data(config(policies=[
        {"name": "global", "tenant": "*", "limit": 100, "burst": 100, "methods": ["GET"]}]))
    assert "QS002" in {f.rule for f in report.findings}


def test_burst_below_limit():
    report = audit_data(config(policies=[
        {"name": "read", "tenant": "acme", "limit": 100, "burst": 20, "methods": ["GET"]}]))
    assert "QS003" in {f.rule for f in report.findings}


def test_non_positive_limit():
    report = audit_data(config(policies=[
        {"name": "bad", "tenant": "acme", "limit": 0, "burst": 10, "methods": ["GET"]}]))
    assert "QS004" in {f.rule for f in report.findings}


def test_effective_quota_minimum():
    policies = [
        {"name": "a", "tenant": "acme", "limit": 100, "burst": 100, "methods": ["GET"]},
        {"name": "b", "tenant": "*", "limit": 20, "burst": 20, "methods": ["GET"]},
    ]
    report = audit_data(config(policies=policies))
    assert report.effective["acme:GET"] == 20


def test_audit_file(tmp_path):
    path = tmp_path / "q.json"
    path.write_text(json.dumps(config()), encoding="utf-8")
    report = audit_file(str(path))
    assert report.policies == 1 and report.endpoints == 1


def test_text_json_and_gate():
    report = audit_data(config(policies=[
        {"name": "bad", "tenant": "*", "limit": 0, "burst": 1, "methods": ["GET"]}]))
    payload = json.loads(render_json(report))
    assert [f["rule"] for f in payload["findings"]] == [f.rule for f in report.sorted()]
    assert all(f.rule in render_text(report) for f in report.findings)
    assert not passes(report, "critical")

def test_missing_input_exits_two(tmp_path):
    import importlib
    cli = importlib.import_module("quotasift.__main__")
    assert cli.main(['--config', str(tmp_path / "missing-input")]) == 2
