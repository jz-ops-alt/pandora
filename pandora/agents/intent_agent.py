from __future__ import annotations

import logging
import time

from ..engine.budget import BudgetLedger
from ..engine.goals import GoalStore, GoalDecomposer
from ..engine.intents import IntentStore
from ..engine.planner import Planner
from ..engine.worker import Worker
from ..operator.handoff import OperatorHandoff
from ..state import Finding
from .base import Agent


class IntentAgent(Agent):
    """Agent that runs the intent engine.

    This agent:
    1. Decomposes engagement goals into sub-goals
    2. Plans intents from goals
    3. Spawns workers to execute intents
    4. Collects results into state
    """

    name = "intent"

    def __init__(
        self,
        config,
        policy,
        state,
        workspace,
        skill_registry=None,
        num_workers: int = 2,
    ):
        super().__init__(config, policy, state, workspace, skill_registry)
        self.num_workers = num_workers

        # Initialize engine components
        db_path = workspace.workspace / "engine" / "intents.db"
        db_path.parent.mkdir(parents=True, exist_ok=True)

        self.intent_store = IntentStore(db_path)
        self.goal_store = GoalStore(db_path)
        self.budget = BudgetLedger(
            task_budget=config.raw.get("engine", {}).get("task_budget", 0),
            intent_budget=config.raw.get("engine", {}).get("intent_budget", 0),
        )
        self.planner = Planner(
            self.intent_store,
            self.goal_store,
            self.budget,
            self.logger,
        )
        self.handoff = OperatorHandoff(
            workspace.workspace / "operator" / "handoffs"
        )
        self._workers: list[Worker] = []

    def run(self) -> None:
        self.enforce_policy("run_intent_engine")
        self.logger.info("[intent] starting intent engine")

        # Decompose goals
        goal_text = self.config.raw.get("goal", "")
        if not goal_text:
            self.logger.warning("[intent] no goal configured, skipping")
            return

        task_id = self.config.engagement
        decomposer = GoalDecomposer()
        sub_goals = decomposer.decompose(goal_text, task_id)

        for goal in sub_goals:
            self.goal_store.create(goal)
            self.logger.info("[intent] created goal: %s", goal.text)

        # Start workers
        for i in range(self.num_workers):
            worker = Worker(
                name=f"worker-{i}",
                intent_store=self.intent_store,
                skill_registry=self.skill_registry,
                budget=self.budget,
                logger=self.logger,
            )
            worker.start(self._make_context)
            self._workers.append(worker)

        # Run planning rounds
        max_rounds = self.config.raw.get("engine", {}).get("max_rounds", 10)
        for round_num in range(max_rounds):
            self.logger.info("[intent] planning round %d", round_num + 1)
            new_intents = self.planner.plan(task_id, self.state)

            if not new_intents:
                # Check if all goals are met
                open_goals = self.goal_store.open_goals(task_id)
                if not open_goals:
                    self.logger.info("[intent] all goals met")
                    break
                # No new intents but open goals remain - wait for workers
                time.sleep(2)

            # Wait for workers to process
            time.sleep(1)

            # Check if any intents are still running
            running = self.intent_store.running_for_task(task_id)
            if not running and not new_intents:
                frontier = self.intent_store.frontier(task_id)
                if not frontier:
                    self.logger.info("[intent] no more work")
                    break

        # Wait for completion
        self.logger.info("[intent] waiting for workers to finish")
        deadline = time.time() + 60
        while time.time() < deadline:
            running = self.intent_store.running_for_task(task_id)
            frontier = self.intent_store.frontier(task_id)
            if not running and not frontier:
                break
            time.sleep(1)

        # Stop workers
        for worker in self._workers:
            worker.stop()

        # Collect results
        self._collect_results(task_id)

        # Record stats
        stats = {
            "goals_total": len(self.goal_store.for_task(task_id)),
            "goals_met": len(self.goal_store.met_goals(task_id)),
            "intents_total": len(self.intent_store.frontier(task_id, limit=10000)),
        }
        for worker in self._workers:
            stats[f"worker_{worker.name}"] = worker.stats()

        self.state.add_note(f"Intent engine completed: {stats}")
        self.logger.info("[intent] intent engine complete: %s", stats)

    def _make_context(self, worker_name: str):
        from ..skills.base import SkillContext
        return SkillContext(
            engagement=self.config.engagement,
            agent=worker_name,
            workspace=self.workspace,
            policy=self.policy,
            state=self.state,
            config=self.config,
        )

    def _collect_results(self, task_id: str) -> None:
        """Collect completed intent results into state."""
        # Get all done intents
        conn = self.intent_store._conn()
        rows = conn.execute(
            "SELECT * FROM intents WHERE task_id = ? AND state = 'done'",
            (task_id,),
        ).fetchall()

        for row in rows:
            intent = self.intent_store._row_to_intent(row)
            if intent.result:
                self.state.add_finding(Finding(
                    title=f"[intent] {intent.title}",
                    severity="info",
                    target=intent.metadata.get("target", ""),
                    description=intent.description,
                    evidence={
                        "intent_id": intent.id,
                        "skill": intent.metadata.get("skill"),
                        "result": intent.result,
                    },
                    remediation="Review intent output.",
                ))
