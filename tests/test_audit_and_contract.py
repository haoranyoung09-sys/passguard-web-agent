"""Unit tests for TaskContract enforcement and HMAC-SHA256 / SHA-256 audit logging."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from audit import AuditLogger, verify_audit_log  # noqa: E402
from security import SecurityPolicy, TaskContract, is_auth_callback_url  # noqa: E402


class TestTaskContractAndAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.policy = SecurityPolicy.from_yaml(REPO_ROOT / "rules.yaml")

    def test_contract_yaml_loading_and_budget(self) -> None:
        contract = TaskContract.from_yaml(REPO_ROOT / "contracts" / "safe-form-fill.yaml")
        self.assertTrue(contract.ephemeral)
        self.assertEqual(contract.max_write_requests, 1)
        self.assertIsNone(contract.check_action("write"))
        contract.record_write()
        err = contract.check_action("write")
        self.assertIsNotNone(err)
        self.assertIn("CONTRACT_WRITE_BUDGET_EXCEEDED", err or "")

    def test_contract_expiration(self) -> None:
        contract = TaskContract(expires_in_seconds=60, created_at=1000.0)
        self.assertIsNone(contract.check_action("read", now=1059.0))
        err = contract.check_action("read", now=1060.0)
        self.assertIsNotNone(err)
        self.assertIn("CONTRACT_EXPIRED", err or "")

    def test_contract_disallowed_action(self) -> None:
        contract = TaskContract.from_yaml(REPO_ROOT / "contracts" / "readonly-research.yaml")
        err = contract.check_action("fill")
        self.assertIsNotNone(err)
        self.assertIn("CONTRACT_DENIED", err or "")

    def test_nottingham_contract_loads_with_strict_guardrails(self) -> None:
        contract = TaskContract.from_yaml(
            REPO_ROOT / "contracts" / "nottingham-moodle-readonly.yaml"
        )
        self.assertEqual(contract.domains, ["moodle.nottingham.ac.uk"])
        self.assertIn("echo360.org.uk", contract.embed_domains)
        self.assertIn("h5p.com", contract.embed_domains)
        self.assertIn("login.microsoftonline.com", contract.auth_domains)
        self.assertIn("sts.nottingham.ac.uk", contract.auth_domains)
        self.assertEqual(
            contract.auth_callback_paths,
            ["/login/", "/auth/oidc/", "/auth/shibboleth/", "/shibboleth.sso/"],
        )
        self.assertIn("/mod/quiz/attempt.php", contract.blocked_url_patterns)
        self.assertIn("action=editsubmission", contract.blocked_url_patterns)
        self.assertEqual(contract.allow, {"navigate", "read", "click"})
        self.assertEqual(contract.max_write_requests, 0)
        self.assertEqual(contract.confirm_writes_mode, "strict")
        self.assertEqual(contract.expires_in_seconds, 3600)
        self.assertFalse(contract.ephemeral)
        self.assertTrue(contract.allow_downloads)
        self.assertEqual(
            contract.allowed_download_extensions,
            [".pdf", ".pptx", ".docx", ".txt", ".md", ".vtt", ".srt"],
        )
        self.assertEqual(
            contract.allowed_download_roots,
            ["~/Documents/MoodleNotes", "~/.passguard-web-agent/downloads"],
        )
        self.assertEqual(len(contract.readonly_safe_post_rules), 2)
        self.assertIsNotNone(contract.check_action("fill"))
        self.assertIsNotNone(contract.check_action("write"))
        self.assertIsNone(contract.check_action("read"))

        # Verify auth callback prefix matching handles optional trailing slash safely
        self.assertTrue(
            is_auth_callback_url(
                "https://moodle.nottingham.ac.uk/login", contract.auth_callback_paths
            )
        )
        self.assertTrue(
            is_auth_callback_url(
                "https://moodle.nottingham.ac.uk/Shibboleth.sso/SAML2/POST",
                contract.auth_callback_paths,
            )
        )
        self.assertFalse(
            is_auth_callback_url(
                "https://moodle.nottingham.ac.uk/login-help", contract.auth_callback_paths
            )
        )

        # Verify backward-compatible defaults on existing contracts
        legacy = TaskContract.from_yaml(REPO_ROOT / "contracts" / "readonly-research.yaml")
        self.assertEqual(legacy.embed_domains, [])
        self.assertEqual(legacy.auth_domains, [])
        self.assertEqual(legacy.auth_callback_paths, [])
        self.assertEqual(legacy.blocked_url_patterns, [])
        self.assertEqual(legacy.readonly_safe_post_rules, [])
        self.assertFalse(legacy.allow_downloads)
        self.assertEqual(legacy.allowed_download_extensions, [])
        self.assertEqual(legacy.allowed_download_roots, [])

    def test_audit_unkeyed_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "session.jsonl"
            logger = AuditLogger(log_path, self.policy, hmac_key=b"")
            logger.record("session_start", "ok", {"token": "Bearer secret_abc_123456789"})
            logger.record("goto", "ok", {"url": "https://example.com"})

            ok, count, msg = verify_audit_log(log_path)
            self.assertTrue(ok, msg)
            self.assertEqual(count, 2)

            # require_hmac must reject unkeyed logs
            ok_req, _, _ = verify_audit_log(log_path, require_hmac=True)
            self.assertFalse(ok_req)

            # Tamper with record #2
            lines = log_path.read_text(encoding="utf-8").splitlines()
            tampered = json.loads(lines[1])
            tampered["outcome"] = "tampered"
            lines[1] = json.dumps(tampered)
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            ok_after, _, msg_after = verify_audit_log(log_path)
            self.assertFalse(ok_after)
            self.assertIn("Tampered record detected", msg_after)

    def test_audit_hmac_keyed_verification(self) -> None:
        secret_key = b"operator-held-hmac-secret-2026"
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "hmac.jsonl"
            logger = AuditLogger(log_path, self.policy, hmac_key=secret_key)
            logger.record("session_start", "ok", {"profile": "bank"})
            logger.record("route_write_oob", "denied", {"url": "https://bank.example.com/pay"})

            ok, count, msg = verify_audit_log(log_path, hmac_key=secret_key, require_hmac=True)
            self.assertTrue(ok, msg)
            self.assertEqual(count, 2)
            self.assertIn("HMAC-SHA256", msg)

            # Wrong key must fail verification
            ok_wrong, _, _ = verify_audit_log(log_path, hmac_key=b"wrong-key", require_hmac=True)
            self.assertFalse(ok_wrong)


if __name__ == "__main__":
    unittest.main()
