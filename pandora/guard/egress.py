from __future__ import annotations

import ipaddress
import logging
import subprocess
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class EgressMode(str, Enum):
    OFF = "off"
    MONITOR = "monitor"
    ENFORCE = "enforce"


@dataclass
class EgressRule:
    destination: str  # IP, CIDR, or domain
    port: int | None = None
    protocol: str = "tcp"
    allowed: bool = True
    reason: str = ""
    source: str = "manual"  # manual | scope | dns


@dataclass
class EgressEvent:
    timestamp: float
    source_ip: str
    destination_ip: str
    destination_port: int
    protocol: str
    action: str  # allowed | blocked | would_block
    reason: str
    process: str = ""


class EgressGuard:
    """Network egress control for Pandora operations.

    Modes:
    - off: no filtering, only logging
    - monitor: log what would be blocked, block nothing
    - enforce: actively block disallowed egress

    This is the Pandora equivalent of Artex's egress-guard,
    adapted for host-level operation rather than container-level.
    """

    def __init__(
        self,
        mode: EgressMode = EgressMode.MONITOR,
        logger: logging.Logger | None = None,
    ):
        self.mode = mode
        self.logger = logger or logging.getLogger("pandora.egress")
        self._rules: list[EgressRule] = []
        self._allowed_ips: set[str] = set()
        self._allowed_networks: list[ipaddress.IPv4Network] = []
        self._events: list[EgressEvent] = []
        self._dns_resolutions: dict[str, list[str]] = {}

    def add_rule(self, rule: EgressRule) -> None:
        self._rules.append(rule)
        self._index_rule(rule)

    def add_scope_targets(self, targets: list[str]) -> None:
        """Add scope targets as automatically allowed destinations."""
        for target in targets:
            self.add_rule(EgressRule(
                destination=target,
                allowed=True,
                reason="Scope target",
                source="scope",
            ))

    def _index_rule(self, rule: EgressRule) -> None:
        if not rule.allowed:
            return
        dest = rule.destination
        try:
            # Check if it's an IP
            ip = ipaddress.ip_address(dest)
            self._allowed_ips.add(str(ip))
        except ValueError:
            try:
                # Check if it's a network
                net = ipaddress.ip_network(dest, strict=False)
                self._allowed_networks.append(net)
            except ValueError:
                # It's a domain - will be resolved via DNS
                pass

    def check_connection(
        self,
        destination_ip: str,
        destination_port: int,
        protocol: str = "tcp",
        source_ip: str = "",
        process: str = "",
    ) -> tuple[bool, str]:
        """Check if a connection should be allowed.

        Returns (allowed, reason).
        """
        # Check explicit IP allowlist
        if destination_ip in self._allowed_ips:
            return True, "Explicit IP allowlist"

        # Check network allowlist
        try:
            addr = ipaddress.ip_address(destination_ip)
            for net in self._allowed_networks:
                if addr in net:
                    return True, f"Network allowlist: {net}"
        except ValueError:
            pass

        # Check DNS-resolved IPs
        for domain, ips in self._dns_resolutions.items():
            if destination_ip in ips:
                return True, f"DNS-resolved: {domain}"

        # Not allowed
        reason = f"Destination {destination_ip}:{destination_port} not in allowlist"

        action = "would_block"
        if self.mode == EgressMode.ENFORCE:
            action = "blocked"
        elif self.mode == EgressMode.OFF:
            action = "allowed"
            reason = "Egress guard disabled"

        event = EgressEvent(
            timestamp=__import__("time").time(),
            source_ip=source_ip,
            destination_ip=destination_ip,
            destination_port=destination_port,
            protocol=protocol,
            action=action,
            reason=reason,
            process=process,
        )
        self._events.append(event)

        if self.mode == EgressMode.ENFORCE:
            self.logger.warning(
                "[egress] BLOCKED %s:%d (%s) from %s process=%s",
                destination_ip, destination_port, protocol,
                source_ip, process,
            )
            return False, reason
        elif self.mode == EgressMode.MONITOR:
            self.logger.warning(
                "[egress] WOULD BLOCK %s:%d (%s) from %s process=%s",
                destination_ip, destination_port, protocol,
                source_ip, process,
            )
            return True, reason + " (monitor mode)"
        else:
            return True, reason

    def record_dns_resolution(self, domain: str, ips: list[str]) -> None:
        """Record DNS resolution for domain-based allowlisting.

        Deliberately does NOT add these into self._allowed_ips - that set is
        for explicitly/manually allowed IPs. Keeping DNS-resolved IPs in
        their own mapping is what lets check_connection() report *why* a
        destination is allowed (explicit vs scope vs DNS-resolved), which
        the calibration report and audit trail depend on.
        """
        self._dns_resolutions[domain] = ips

    def resolve_and_allow(self, domain: str) -> list[str]:
        """Resolve a domain and add its IPs to the allowlist."""
        try:
            result = subprocess.run(
                ["dig", "+short", "A", domain],
                capture_output=True,
                text=True,
                timeout=10,
            )
            ips = [
                line.strip()
                for line in result.stdout.splitlines()
                if line.strip()
            ]
            if ips:
                self.record_dns_resolution(domain, ips)
            return ips
        except Exception as exc:
            self.logger.error("DNS resolution failed for %s: %s", domain, exc)
            return []

    def get_events(self, limit: int = 100) -> list[EgressEvent]:
        return self._events[-limit:]

    def export_events(self, path: str | Path) -> Path:
        import json
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        data = [
            {
                "timestamp": e.timestamp,
                "source_ip": e.source_ip,
                "destination_ip": e.destination_ip,
                "destination_port": e.destination_port,
                "protocol": e.protocol,
                "action": e.action,
                "reason": e.reason,
                "process": e.process,
            }
            for e in self._events
        ]
        path.write_text(json.dumps(data, indent=2))
        return path

    def calibration_report(self) -> str:
        """Generate a calibration report for monitor mode."""
        blocked = [e for e in self._events if e.action in ("blocked", "would_block")]
        lines = [
            "# Egress Guard Calibration Report",
            f"Mode: {self.mode.value}",
            f"Total events: {len(self._events)}",
            f"Would block: {len(blocked)}",
            "",
            "## Top blocked destinations:",
        ]
        dest_counts: dict[str, int] = {}
        for e in blocked:
            key = f"{e.destination_ip}:{e.destination_port}"
            dest_counts[key] = dest_counts.get(key, 0) + 1

        for dest, count in sorted(dest_counts.items(), key=lambda x: -x[1])[:20]:
            lines.append(f"  {dest} - {count} attempts")

        return "\n".join(lines)