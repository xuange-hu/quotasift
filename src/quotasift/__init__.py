"""quotasift - API quota and rate-limit fairness verifier.

Zero dependency. Reads rate-limit policies and endpoint inventory, finds write
endpoints without a policy, shared cross-tenant buckets, impossible bursts and
inverted limits, then reports effective per-tenant quota.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    why: str


RULES: tuple[Rule, ...] = (
    Rule("QS001", "write endpoint without policy", "high", "mutating endpoint has no rate limit"),
    Rule("QS002", "shared cross-tenant bucket", "high", "one tenant can exhaust the bucket for everyone"),
    Rule("QS003", "burst below sustained limit", "medium", "burst capacity cannot absorb a normal spike"),
    Rule("QS004", "non-positive limit", "critical", "limit blocks all traffic or is meaningless"),
    Rule("QS005", "endpoint without any policy", "medium", "endpoint is not covered by a rate-limit policy"),
)
RULE_BY_ID = {r.id: r for r in RULES}


@dataclass(frozen=True)
class Finding:
    source: str
    line: int
    rule: str
    title: str
    severity: str
    why: str
    evidence: str

    def as_dict(self) -> dict:
        return {"source": self.source, "line": self.line, "rule": self.rule,
                "title": self.title, "severity": self.severity, "why": self.why,
                "evidence": self.evidence}


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    policies: int = 0
    endpoints: int = 0
    effective: dict[str, int] = field(default_factory=dict)

    def sorted(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEV_ORDER[f.severity], f.source, f.line, f.rule))

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def as_dict(self) -> dict:
        return {"findings": [f.as_dict() for f in self.sorted()],
                "finding_count": len(self.findings), "counts": self.counts(),
                "policies": self.policies, "endpoints": self.endpoints,
                "effective_quota": self.effective,
                "notes": self.notes, "errors": self.errors}


def _line_of(text: str, name: str) -> int:
    pattern = re.compile(r'"' + re.escape(name) + r'"')
    for idx, line in enumerate(text.splitlines(), 1):
        if pattern.search(line):
            return idx
    return 0


def audit_file(path: str) -> Report:
    report = Report()
    try:
        with open(path, encoding="utf-8") as fh:
            raw = fh.read()
        cfg = json.loads(raw)
    except (OSError, ValueError) as exc:
        report.errors.append(f"{path}: {exc}")
        return report
    source = path.split("/")[-1].split("\\")[-1]

    def add(rule_id: str, line: int, evidence: str) -> None:
        r = RULE_BY_ID[rule_id]
        report.findings.append(Finding(source, max(0, line), r.id, r.title, r.severity, r.why, evidence[:200]))

    policies = cfg.get("policies") if isinstance(cfg, dict) else None
    endpoints = cfg.get("endpoints") if isinstance(cfg, dict) else None
    if not isinstance(policies, list) or not isinstance(endpoints, list):
        report.errors.append(f"{path}: expected 'policies' and 'endpoints' lists")
        return report
    report.policies, report.endpoints = len(policies), len(endpoints)

    for pol in policies:
        if not isinstance(pol, dict):
            continue
        name = str(pol.get("name") or "policy")
        line = _line_of(raw, name)
        limit = int(pol.get("limit") or 0)
        burst = int(pol.get("burst") or 0)
        tenant = str(pol.get("tenant") or "*")
        if limit <= 0:
            add("QS004", line, f"policy={name} limit={limit}")
        if tenant == "*":
            add("QS002", line, f"policy={name} tenant=* (shared bucket)")
        if 0 < burst < limit:
            add("QS003", line, f"policy={name} burst={burst} limit={limit}")

    for ep in endpoints:
        if not isinstance(ep, dict):
            continue
        path_name = str(ep.get("path") or "")
        method = str(ep.get("method") or "GET").upper()
        tenant = str(ep.get("tenant") or "*")
        line = _line_of(raw, path_name)
        matches = [p for p in policies if isinstance(p, dict)
                   and str(p.get("tenant") or "*") in {tenant, "*"}
                   and method in {str(m).upper() for m in (p.get("methods") or [])}]
        if not matches:
            add("QS005", line, f"{method} {path_name} tenant={tenant}")
            if ep.get("write"):
                add("QS001", line, f"{method} {path_name} write=true")
            continue
        key = f"{tenant}:{method}"
        effective = min(int(p.get("limit") or 0) for p in matches)
        report.effective[key] = min(report.effective.get(key, effective), effective)

    if not report.findings:
        report.notes.append("every endpoint has an isolated policy; absence of findings is not proof of fair limits")
    report.notes.append("effective quota is the minimum matching limit; tenant='*' policies are shared buckets")
    return report


def audit_data(cfg: dict) -> Report:
    import os, tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
        json.dump(cfg, fh, ensure_ascii=False)
        path = fh.name
    try:
        return audit_file(path)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def render_text(report: Report) -> str:
    lines = ["quotasift report",
             f"  policies    : {report.policies}",
             f"  endpoints   : {report.endpoints}",
             f"  findings    : {len(report.findings)}"]
    for key, value in sorted(report.effective.items()):
        lines.append(f"  effective {key}: {value}/window")
    for f in report.sorted():
        lines.append(f"  [{f.severity:<8}] {f.rule} {f.source}:{f.line} {f.title}")
        lines.append(f"             evidence: {f.evidence}")
    lines += [f"  note: {n}" for n in report.notes]
    lines += [f"  error: {e}" for e in report.errors]
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps(report.as_dict(), indent=2, ensure_ascii=False)


def passes(report: Report, fail_on: str | None) -> bool:
    if not fail_on or fail_on == "none":
        return True
    limit = SEV_ORDER.get(fail_on, len(SEVERITIES))
    return all(SEV_ORDER[f.severity] > limit for f in report.findings)
