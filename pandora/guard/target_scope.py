from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass
class Target:
    kind: str  # "ip" | "domain" | "cidr" | "url"
    host: str
    port: int | None = None
    path: str = ""


class TargetScopeGuard:
    """Validates that operations stay within authorized scope.

    Similar to Artex's intercept.TargetScope, this guard checks
    every network target an agent or skill tries to reach against
    the engagement's authorized scope.
    """

    def __init__(self, allowed_targets: list[str], blocked_targets: list[str] | None = None):
        self.allowed = [self._parse(t) for t in allowed_targets]
        self.blocked = [self._parse(t) for t in (blocked_targets or [])]

    def check(self, target: str) -> tuple[bool, str]:
        """Check if a target is within scope."""
        parsed = self._parse(target)

        # Check blocked first
        for b in self.blocked:
            if self._matches(parsed, b):
                return False, f"Target matches blocked entry: {b.host}"

        # Check allowed
        for a in self.allowed:
            if self._matches(parsed, a):
                return True, f"Target matches allowed entry: {a.host}"

        return False, f"Target '{target}' is outside authorized scope"

    def extract_targets(self, text: str) -> list[Target]:
        """Extract network targets from arbitrary text."""
        targets = []

        # URLs
        for match in re.finditer(r'https?://[^\s<>"\']+', text):
            url = match.group(0)
            parsed = urlparse(url)
            targets.append(Target(
                kind="url",
                host=parsed.hostname or "",
                port=parsed.port,
                path=parsed.path,
            ))

        # IP:port
        for match in re.finditer(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d+)\b', text):
            targets.append(Target(
                kind="ip",
                host=match.group(1),
                port=int(match.group(2)),
            ))

        # Bare IPs
        for match in re.finditer(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b', text):
            targets.append(Target(
                kind="ip",
                host=match.group(1),
            ))

        # CIDR
        for match in re.finditer(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2})\b', text):
            targets.append(Target(
                kind="cidr",
                host=match.group(1),
            ))

        # host:port
        for match in re.finditer(r'\b([a-zA-Z0-9.-]+):(\d+)\b', text):
            host = match.group(1)
            if not host.replace(".", "").isdigit():
                targets.append(Target(
                    kind="domain",
                    host=host,
                    port=int(match.group(2)),
                ))

        return targets

    def check_text(self, text: str) -> list[tuple[Target, bool, str]]:
        """Extract and check all targets in text."""
        results = []
        for target in self.extract_targets(text):
            allowed, reason = self.check(target.host)
            results.append((target, allowed, reason))
        return results

    def _parse(self, target: str) -> Target:
        target = target.strip()
        if "://" in target:
            parsed = urlparse(target)
            return Target(
                kind="url",
                host=parsed.hostname or target,
                port=parsed.port,
                path=parsed.path,
            )
        if "/" in target:
            return Target(kind="cidr", host=target)
        try:
            ipaddress.ip_address(target)
            return Target(kind="ip", host=target)
        except ValueError:
            pass
        if ":" in target:
            host, port = target.rsplit(":", 1)
            if port.isdigit():
                return Target(kind="domain", host=host, port=int(port))
        return Target(kind="domain", host=target)

    def _matches(self, target: Target, scope: Target) -> bool:
        if scope.kind == "cidr":
            try:
                network = ipaddress.ip_network(scope.host, strict=False)
                addr = ipaddress.ip_address(target.host)
                return addr in network
            except ValueError:
                return False

        if target.host == scope.host:
            return True

        # Wildcard domain matching
        if scope.host.startswith("*."):
            suffix = scope.host[1:]
            return target.host.endswith(suffix)

        return False
