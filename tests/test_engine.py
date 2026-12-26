import tempfile
import time
import unittest
from pathlib import Path

from pandora.engine.budget import BudgetLedger, BudgetExceeded
from pandora.engine.goals import Goal, GoalDecomposer, GoalStore
from pandora.engine.intents import Intent, IntentState, IntentStore
from pandora.engine.planner import Planner


class IntentStoreTests(unittest.TestCase):
    def test_create_and_get(self):
        with tempfile.TemporaryDirectory() as td:
            store = IntentStore(Path(td) / "test.db")
            intent = Intent(
                id="test-1",
                task_id="task-1",
                goal_id="goal-1",
                title="Test intent",
                description="Test description",
            )
            store.create(intent)

            retrieved = store.get("test-1")
            self.assertIsNotNone(retrieved)
            self.assertEqual(retrieved.title, "Test intent")
            self.assertEqual(retrieved.state, IntentState.OPEN)

    def test_claim_next(self):
        with tempfile.TemporaryDirectory() as td:
            store = IntentStore(Path(td) / "test.db")
            intent = Intent(
                id="test-1",
                task_id="task-1",
                goal_id="goal-1",
                title="Test intent",
                description="Test",
                priority=5,
            )
            store.create(intent)

            claimed = store.claim_next("worker-1")
            self.assertIsNotNone(claimed)
            self.assertEqual(claimed.state, IntentState.RUNNING)
            self.assertEqual(claimed.owner, "worker-1")

            # Second claim should return None
            claimed2 = store.claim_next("worker-2")
            self.assertIsNone(claimed2)

    def test_settle(self):
        with tempfile.TemporaryDirectory() as td:
            store = IntentStore(Path(td) / "test.db")
            intent = Intent(
                id="test-1",
                task_id="task-1",
                goal_id="goal-1",
                title="Test",
                description="Test",
            )
            store.create(intent)
            store.claim_next("worker-1")

            success = store.settle("test-1", IntentState.DONE, result={"key": "value"})
            self.assertTrue(success)

            retrieved = store.get("test-1")
            self.assertEqual(retrieved.state, IntentState.DONE)
            self.assertEqual(retrieved.result["key"], "value")


class GoalStoreTests(unittest.TestCase):
    def test_create_and_query(self):
        with tempfile.TemporaryDirectory() as td:
            store = GoalStore(Path(td) / "test.db")
            goal = Goal(
                id="g1",
                task_id="task-1",
                text="Test goal",
                vuln_class="web",
            )
            store.create(goal)

            goals = store.for_task("task-1")
            self.assertEqual(len(goals), 1)
            self.assertEqual(goals[0].text, "Test goal")

            open_goals = store.open_goals("task-1")
            self.assertEqual(len(open_goals), 1)

            goal.state = "met"
            store.update(goal)

            open_goals = store.open_goals("task-1")
            self.assertEqual(len(open_goals), 0)


class GoalDecomposerTests(unittest.TestCase):
    def test_decompose_web_goal(self):
        decomposer = GoalDecomposer()
        goals = decomposer.decompose("Assess web application security", "task-1")
        self.assertGreater(len(goals), 0)
        self.assertTrue(any(g.vuln_class == "web" for g in goals))

    def test_decompose_general_goal(self):
        decomposer = GoalDecomposer()
        goals = decomposer.decompose("Perform security assessment", "task-1")
        self.assertGreater(len(goals), 0)


class BudgetLedgerTests(unittest.TestCase):
    def test_check_and_consume(self):
        budget = BudgetLedger(task_budget=100, intent_budget=50)
        self.assertTrue(budget.check_intent("i1", 30))
        budget.consume_intent("i1", 30)
        self.assertTrue(budget.check_intent("i1", 20))
        self.assertFalse(budget.check_intent("i1", 30))  # Would exceed intent budget

    def test_task_budget(self):
        budget = BudgetLedger(task_budget=50, intent_budget=0)
        self.assertTrue(budget.check_intent("i1", 40))
        budget.consume_intent("i1", 40)
        self.assertFalse(budget.check_intent("i2", 20))  # Would exceed task budget


class PlannerTests(unittest.TestCase):
    def test_plan_creates_intents(self):
        with tempfile.TemporaryDirectory() as td:
            intent_store = IntentStore(Path(td) / "test.db")
            goal_store = GoalStore(Path(td) / "test.db")
            budget = BudgetLedger()

            goal = Goal(
                id="g1",
                task_id="task-1",
                text="Port scan localhost",
                vuln_class="recon",
                priority=10,
            )
            goal_store.create(goal)

            class MockState:
                targets = ["127.0.0.1"]
                findings = []

            planner = Planner(intent_store, goal_store, budget)
            new_intents = planner.plan("task-1", MockState())

            self.assertGreater(len(new_intents), 0)

            frontier = intent_store.frontier("task-1")
            self.assertGreater(len(frontier), 0)


if __name__ == "__main__":
    unittest.main()
