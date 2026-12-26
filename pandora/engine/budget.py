from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field


class BudgetExceeded(Exception):
    """Raised when a budget limit is exceeded."""
    def __init__(self, scope: str, limit: int, used: int):
        self.scope = scope
        self.limit = limit
        self.used = used
        super().__init__(
            f"{scope} budget exceeded: {used}/{limit}"
        )


@dataclass
class BudgetLedger:
    """Tracks token/call budgets for tasks and intents."""

    task_budget: int = 0  # 0 = unlimited
    intent_budget: int = 0  # 0 = unlimited
    _task_used: int = 0
    _intent_used: dict[str, int] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def check_intent(self, intent_id: str, estimated_tokens: int = 0) -> bool:
        """Check if an intent can proceed within budget."""
        with self._lock:
            if self.intent_budget > 0:
                used = self._intent_used.get(intent_id, 0)
                if used + estimated_tokens > self.intent_budget:
                    return False
            if self.task_budget > 0:
                if self._task_used + estimated_tokens > self.task_budget:
                    return False
            return True

    def consume_intent(self, intent_id: str, tokens: int) -> None:
        """Record token consumption for an intent."""
        with self._lock:
            self._intent_used[intent_id] = (
                self._intent_used.get(intent_id, 0) + tokens
            )
            self._task_used += tokens

    def intent_remaining(self, intent_id: str) -> int:
        with self._lock:
            if self.intent_budget <= 0:
                return -1  # unlimited
            used = self._intent_used.get(intent_id, 0)
            return max(0, self.intent_budget - used)

    def task_remaining(self) -> int:
        with self._lock:
            if self.task_budget <= 0:
                return -1
            return max(0, self.task_budget - self._task_used)

    def task_utilization(self) -> float:
        with self._lock:
            if self.task_budget <= 0:
                return 0.0
            return self._task_used / self.task_budget

    def reset_intent(self, intent_id: str) -> None:
        with self._lock:
            self._intent_used.pop(intent_id, None)
