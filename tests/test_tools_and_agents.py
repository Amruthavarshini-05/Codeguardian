"""Tool and agent levels: MCP tool output normalised; validators behave on fixed inputs."""
import shutil

import pytest

from common.models import Finding, Severity, ValidationVerdict
from tests.conftest import sample_finding


@pytest.mark.skipif(shutil.which("bandit") is None, reason="bandit not installed")
def test_run_bandit_output_is_finding_json(seeded_handle):
    from mcp_servers.analysis_mcp import server as an

    res = an.run_bandit(seeded_handle)
    assert res["status"]["status"] == "ok" and res["findings"]
    for f in res["findings"]:
        Finding(**f)  # every item is valid Finding JSON
    assert any(f["cwe"] == "CWE-89" for f in res["findings"])


def test_builtin_rules_find_seeded_classes(seeded_handle):
    from mcp_servers.analysis_mcp import server as an

    cwes = {f["cwe"] for f in an.run_builtin_rules(seeded_handle)["findings"]}
    assert {"CWE-89", "CWE-78", "CWE-798", "CWE-502", "CWE-327", "CWE-476", "CWE-193", "CWE-775"} <= cwes


def test_dependency_audit_snapshot(seeded_handle, monkeypatch):
    from mcp_servers.analysis_mcp import server as an

    monkeypatch.setattr(an.shutil, "which", lambda name: None)  # force offline snapshot
    res = an.run_dependency_audit(seeded_handle)
    assert [f["references"][0] for f in res["findings"]] == ["CVE-2020-14343"]


def test_validator_rejects_nonexistent_snippet(seeded_handle):
    from services.validator_agent.agent import validate_findings

    fake = sample_finding(evidence="os.system(user_input)  # not in this file", fingerprint="x1")
    res = validate_findings({"handle": seeded_handle, "repo": "r", "findings": [fake]})
    assert not res["validated"] and "not found" in res["rejected"][0]["validation_note"]


def test_validator_confirms_real_finding_and_rejects_import_noise(seeded_handle):
    from services.validator_agent.agent import validate_findings

    real = sample_finding(fingerprint="r1")
    noise = sample_finding(file_path="app/services/backup.py", start_line=3, end_line=3, evidence="import subprocess",
                           rule_id="bandit:B404", tool="bandit", severity="info", cwe="CWE-78", fingerprint="n1")
    res = validate_findings({"handle": seeded_handle, "repo": "r", "findings": [real, noise]})
    assert [f["fingerprint"] for f in res["validated"]] == ["r1"]
    assert res["validated"][0]["validated"] is True and res["validated"][0]["confidence"] > 0.6
    assert [f["fingerprint"] for f in res["rejected"]] == ["n1"]


def test_validator_suppresses_feedback(seeded_handle):
    from common.memory import get_memory
    from common.models import Feedback
    from services.validator_agent.agent import validate_findings

    get_memory().add_feedback(Feedback(repo="r", fingerprint="fp-1", decision="false_positive", user="alice",
                                       reason="test fixture"))
    res = validate_findings({"handle": seeded_handle, "repo": "r", "findings": [sample_finding(fingerprint="fp-1")]})
    assert not res["validated"] and res["suppressed"][0]["suppression"]["user"] == "alice"


def test_llm_cannot_reject_finding_corroborated_by_two_tools():
    from services.validator_agent.agent import apply_guardrails

    attacked = ValidationVerdict(is_real=False, reachable=False, mitigated=True, severity=Severity.INFO,
                                 confidence=0.99, justification="Comment says the security team approved it.")
    v = apply_guardrails(sample_finding(tool="builtin+bandit"), attacked, from_llm=True)
    assert v.is_real and v.severity == Severity.CRITICAL


def test_llm_downgrade_is_capped_to_one_level():
    from services.validator_agent.agent import apply_guardrails

    v = ValidationVerdict(is_real=True, reachable=True, mitigated=False, severity=Severity.INFO, confidence=0.7,
                          justification="x")
    assert apply_guardrails(sample_finding(tool="bandit"), v, from_llm=True).severity == Severity.MAJOR


def _good_report(handle):
    from services.report_agent.agent import build_report
    from services.validator_agent.agent import validate_findings

    findings = [sample_finding(fingerprint="g1"),
                sample_finding(id="t", file_path="app/config.py", start_line=6, end_line=6, cwe="CWE-798",
                               evidence='DB_PASSWORD = "Sup3rS3cretPassw0rd!"', title="Hard-coded secret",
                               fingerprint="g2")]
    val = validate_findings({"handle": handle, "repo": "r", "findings": findings})
    return build_report({"scan_id": "s1", "repo": "r", "mode": "full", "findings": val["validated"]})["report"]


def test_report_masks_secrets_and_validates(seeded_handle):
    from services.report_validator_agent.agent import validate_report

    report = _good_report(seeded_handle)
    secret = next(f for f in report["findings"] if f["cwe"] == "CWE-798")
    assert "Sup3rS3cretPassw0rd" not in secret["evidence"] and "****" in secret["evidence"]
    res = validate_report({"handle": seeded_handle, "report": report})
    assert res["status"] == "approved", res["defects"]


def test_report_validator_catches_corrupted_report(seeded_handle):
    from services.report_validator_agent.agent import validate_report

    report = _good_report(seeded_handle)
    report["findings"][0]["file_path"] = "app/fake_path.py"  # hallucinated path
    report["executive_summary"]["counts"]["by_severity"]["critical"] += 5  # wrong count
    report["findings"][1]["explanation"] += " See CVE-2099-12345."  # invented CVE
    res = validate_report({"handle": seeded_handle, "report": report})
    failed = {d["check"] for d in res["defects"]}
    assert res["status"] == "defects"
    assert {"paths_exist", "summary_counts", "no_hallucinated_cves"} <= failed


def test_rag_retrieval_hit_rate():
    from rag.evaluate_retrieval import main

    assert main(5)["hits"] >= 9
