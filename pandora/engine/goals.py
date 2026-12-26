from __future__ import annotations

import json
import sqlite3
import time
import uuid
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any


@dataclass
class Goal:
    id: str
    task_id: str
    text: str
    vuln_class: str = ""
    state: str = "open"  # open | met | failed
    priority: int = 0
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Goal":
        return cls(**data)


class GoalStore:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        conn = sqlite3.connect(str(self.db_path))
        conn.execute("""
            CREATE TABLE IF NOT EXISTS goals (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                text TEXT NOT NULL,
                vuln_class TEXT DEFAULT '',
                state TEXT DEFAULT 'open',
                priority INTEGER DEFAULT 0,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                metadata TEXT DEFAULT '{}'
            )
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_goals_task ON goals(task_id, state)
        """)
        conn.commit()
        conn.close()

    def create(self, goal: Goal) -> Goal:
        conn = sqlite3.connect(str(self.db_path))
        conn.execute("""
            INSERT INTO goals VALUES (?,?,?,?,?,?,?,?,?)
        """, (
            goal.id, goal.task_id, goal.text, goal.vuln_class,
            goal.state, goal.priority, goal.created_at, goal.updated_at,
            json.dumps(goal.metadata),
        ))
        conn.commit()
        conn.close()
        return goal

    def get(self, goal_id: str) -> Goal | None:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM goals WHERE id = ?", (goal_id,)
        ).fetchone()
        conn.close()
        if not row:
            return None
        return self._row_to_goal(row)

    def update(self, goal: Goal) -> None:
        goal.updated_at = time.time()
        conn = sqlite3.connect(str(self.db_path))
        conn.execute("""
            UPDATE goals SET text=?, vuln_class=?, state=?, priority=?, updated_at=?, metadata=?
            WHERE id=?
        """, (
            goal.text, goal.vuln_class, goal.state, goal.priority,
            goal.updated_at, json.dumps(goal.metadata), goal.id,
        ))
        conn.commit()
        conn.close()

    def for_task(self, task_id: str) -> list[Goal]:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM goals WHERE task_id = ? ORDER BY priority DESC, created_at",
            (task_id,),
        ).fetchall()
        conn.close()
        return [self._row_to_goal(r) for r in rows]

    def open_goals(self, task_id: str) -> list[Goal]:
        return [g for g in self.for_task(task_id) if g.state == "open"]

    def met_goals(self, task_id: str) -> list[Goal]:
        return [g for g in self.for_task(task_id) if g.state == "met"]

    def _row_to_goal(self, row: sqlite3.Row) -> Goal:
        return Goal(
            id=row["id"],
            task_id=row["task_id"],
            text=row["text"],
            vuln_class=row["vuln_class"],
            state=row["state"],
            priority=row["priority"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            metadata=json.loads(row["metadata"] or "{}"),
        )


class GoalDecomposer:
    """Decomposes a high-level assessment goal into concrete sub-goals.

    For MVP this uses a rule-based approach. A future LLM-backed
    decomposer can replace this without changing the interface.
    """

    VULN_CLASS_MAP = {
        "web": ["http_probe", "dir_bruteforce", "ssl_analyze"],
        "network": ["port_scan", "service_enum", "dns_enum"],
        "ad": ["ad_enum", "kerberoast", "bloodhound_collect"],
        "cloud": ["iam_enum", "s3_audit"],
        "smb": ["smb_enum"],
        "ldap": ["ldap_enum"],
    }

    def decompose(self, goal_text: str, task_id: str) -> list[Goal]:
        """Decompose a goal text into sub-goals.

        This is the rule-based MVP. It looks for keywords in the goal
        text and generates appropriate sub-goals.
        """
        text_lower = goal_text.lower()
        goals = []

        # Check for explicit vuln class hints
        for vuln_class, skills in self.VULN_CLASS_MAP.items():
            if vuln_class in text_lower:
                for skill in skills:
                    goals.append(Goal(
                        id=str(uuid.uuid4()),
                        task_id=task_id,
                        text=f"Execute {skill} for {goal_text}",
                        vuln_class=vuln_class,
                        priority=10,
                    ))

        # If no specific class matched, create general recon goals
        if not goals:
            goals.append(Goal(
                id=str(uuid.uuid4()),
                task_id=task_id,
                text=f"Perform reconnaissance for {goal_text}",
                vuln_class="recon",
                priority=10,
            ))
            goals.append(Goal(
                id=str(uuid.uuid4()),
                task_id=task_id,
                text=f"Identify services for {goal_text}",
                vuln_class="recon",
                priority=5,
            ))

        return goals
