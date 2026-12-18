"""Unit level: schema, path safety, gate policy, signatures, masking."""
import hashlib
import hmac

import pytest
from pydantic import ValidationError

from common.gate_policy import decide
from common.logging import mask_secrets
from common.models import Finding
from common.security import verify_github_signature
from tests.conftest import sample_finding


def test_finding_validates_sample_json():
    f = Finding(**sample_finding())
    assert f.category.value == "vulnerability" and f.severity.value == "critical"
    assert f.compute_fingerprint() == Finding(**sample_finding(id="other")).compute_fingerprint()


def test_finding_rejects_bad_enum():
    with pytest.raises(ValidationError):
        Finding(**sample_finding(severity="catastrophic"))


def test_path_traversal_rejected(seeded_handle):
    from mcp_servers.repo_mcp import server as repo

    with pytest.raises(ValueError):
        repo.read_file(seeded_handle, "../../etc/passwd")
    with pytest.raises(ValueError):
        repo.list_files("../..")


def test_read_file_numbers_lines(seeded_handle):
    from mcp_servers.repo_mcp import server as repo

    out = repo.read_file(seeded_handle, "app/config.py", 1, 2)
    assert out.splitlines()[0].startswith("1: ") and out.splitlines()[1].startswith("2: ")
    assert repo.get_file_hash(seeded_handle, "nope.py") == {"exists": False}


def test_gate_blocks_on_one_critical():
    assert decide([Finding(**sample_finding())]).decision == "BLOCK"


def test_gate_approves_with_warnings_for_minor_and_smells():
    d = decide([Finding(**sample_finding(severity="minor", category="bug")),
                Finding(**sample_finding(severity="info", category="code_smell"))])
    assert d.decision == "APPROVE" and len(d.warnings) == 2 and d.review_event == "APPROVE"


def test_gate_major_smell_does_not_block():
    assert decide([Finding(**sample_finding(severity="major", category="code_smell"))]).decision == "APPROVE"


def test_gate_fails_closed():
    d = decide([], scan_ok=False, error="timeout")
    assert d.decision == "BLOCK" and d.conclusion == "failure" and "timeout" in d.reason


def test_github_signature():
    body, secret = b'{"a":1}', "s3cret"
    sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    assert verify_github_signature(secret, body, sig)
    assert not verify_github_signature(secret, body + b" ", sig)
    assert not verify_github_signature(secret, body, None)


def test_secret_masking_in_logs():
    masked = mask_secrets('password = "hunter22hunter" key AKIAIOSFODNN7EXAMPLE')
    assert "hunter22hunter" not in masked and "AKIAIOSFODNN7EXAMPLE" not in masked
