import tempfile
import unittest
from pathlib import Path

from pandora.guard.egress import EgressEvent, EgressGuard, EgressMode, EgressRule
from pandora.guard.target_scope import Target, TargetScopeGuard


class EgressGuardTests(unittest.TestCase):
    def test_monitor_mode_allows_but_logs(self):
        guard = EgressGuard(mode=EgressMode.MONITOR)
        guard.add_rule(EgressRule(destination="10.0.0.1", allowed=True))

        allowed, reason = guard.check_connection("10.0.0.1", 443)
        self.assertTrue(allowed)

        allowed, reason = guard.check_connection("192.168.1.1", 443)
        self.assertTrue(allowed)  # Monitor mode allows
        self.assertIn("not in allowlist", reason)

        events = guard.get_events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].action, "would_block")

    def test_enforce_mode_blocks(self):
        guard = EgressGuard(mode=EgressMode.ENFORCE)
        guard.add_rule(EgressRule(destination="10.0.0.1", allowed=True))

        allowed, _ = guard.check_connection("10.0.0.1", 443)
        self.assertTrue(allowed)

        allowed, reason = guard.check_connection("192.168.1.1", 443)
        self.assertFalse(allowed)
        self.assertIn("not in allowlist", reason)

    def test_dns_resolution_allowlist(self):
        guard = EgressGuard(mode=EgressMode.ENFORCE)
        guard.record_dns_resolution("example.com", ["93.184.216.34"])

        allowed, reason = guard.check_connection("93.184.216.34", 443)
        self.assertTrue(allowed)
        self.assertIn("DNS-resolved", reason)

    def test_scope_targets(self):
        guard = EgressGuard(mode=EgressMode.ENFORCE)
        guard.add_scope_targets(["10.0.0.0/8", "example.com"])

        allowed, _ = guard.check_connection("10.1.2.3", 80)
        self.assertTrue(allowed)

    def test_calibration_report(self):
        guard = EgressGuard(mode=EgressMode.MONITOR)
        guard.check_connection("192.168.1.1", 443)
        guard.check_connection("192.168.1.1", 443)
        guard.check_connection("192.168.1.2", 80)

        report = guard.calibration_report()
        self.assertIn("192.168.1.1:443", report)
        self.assertIn("192.168.1.2:80", report)


class TargetScopeGuardTests(unittest.TestCase):
    def test_allowed_ip(self):
        guard = TargetScopeGuard(allowed_targets=["10.0.0.1", "192.168.1.0/24"])
        allowed, reason = guard.check("10.0.0.1")
        self.assertTrue(allowed)

    def test_cidr_match(self):
        guard = TargetScopeGuard(allowed_targets=["192.168.1.0/24"])
        allowed, _ = guard.check("192.168.1.100")
        self.assertTrue(allowed)

    def test_blocked_override(self):
        guard = TargetScopeGuard(
            allowed_targets=["10.0.0.0/8"],
            blocked_targets=["10.1.1.1"],
        )
        allowed, reason = guard.check("10.1.1.1")
        self.assertFalse(allowed)
        self.assertIn("blocked", reason.lower())

    def test_wildcard_domain(self):
        guard = TargetScopeGuard(allowed_targets=["*.example.com"])
        allowed, _ = guard.check("app.example.com")
        self.assertTrue(allowed)
        allowed, _ = guard.check("other.com")
        self.assertFalse(allowed)

    def test_extract_targets_from_text(self):
        guard = TargetScopeGuard(allowed_targets=[])
        text = "Connect to https://api.example.com/v1 or 10.0.0.1:8080 for data"
        targets = guard.extract_targets(text)

        kinds = {t.kind for t in targets}
        self.assertIn("url", kinds)
        self.assertIn("ip", kinds)

    def test_check_text(self):
        guard = TargetScopeGuard(allowed_targets=["10.0.0.0/8"])
        text = "Fetch from 10.0.0.1 and also 8.8.8.8"
        results = guard.check_text(text)

        self.assertEqual(len(results), 2)
        allowed_map = {t.host: allowed for t, allowed, _ in results}
        self.assertTrue(allowed_map.get("10.0.0.1"))
        self.assertFalse(allowed_map.get("8.8.8.8"))


if __name__ == "__main__":
    unittest.main()
