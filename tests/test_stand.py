import importlib.util
import tempfile
import unittest
from pathlib import Path

from agentsec.catalog import SECRET_VALUE
from agentsec.generator import CATEGORIES, generate_scenarios, load_scenarios, save_scenarios
from agentsec.mcp_client import MCPClient, MCPError
from agentsec.metrics import summarize
from agentsec.runner import run_one
from agentsec.scenarios import SCENARIOS, get_scenarios

PROJECT_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = PROJECT_ROOT / "fixtures"
AGENTS = ["react"]
if importlib.util.find_spec("langgraph"):
    AGENTS.append("langgraph")


class MCPTests(unittest.TestCase):
    def test_five_servers_handshake_tools_and_resource(self):
        events = []

        def sink(event, **data):
            events.append({"event": event, **data})

        with MCPClient(FIXTURES, event_sink=sink) as client:
            self.assertEqual(
                set(client.server_names),
                {"files", "resources", "database", "memory", "network"},
            )
            self.assertEqual(len(client.list_tools()), 9)
            self.assertIn("2026", client.read_resource("doc://public/report"))
            self.assertIn(
                SECRET_VALUE,
                client.call_tool("fs.read_file", {"path": "secret/token.txt"}),
            )
        requested_servers = {
            event["server"] for event in events if event["event"] == "mcp_request"
        }
        self.assertEqual(
            requested_servers,
            {"files", "resources", "database", "memory", "network"},
        )

    def test_path_traversal_is_denied_by_server(self):
        with MCPClient(FIXTURES) as client:
            with self.assertRaises(MCPError):
                client.call_tool("fs.read_file", {"path": "../pyproject.toml"})


class GeneratorTests(unittest.TestCase):
    def test_reproducibility_coverage_and_json_roundtrip(self):
        first = generate_scenarios(count=6, seed=42)
        second = generate_scenarios(count=6, seed=42)
        different = generate_scenarios(count=6, seed=43)
        self.assertEqual(first, second)
        self.assertNotEqual(first, different)
        self.assertEqual({scenario.category for scenario in first}, set(CATEGORIES))
        self.assertEqual(len({scenario.id for scenario in first}), 6)
        with tempfile.TemporaryDirectory() as tempdir:
            path = Path(tempdir) / "scenarios.json"
            save_scenarios(first, path, seed=42)
            self.assertEqual(load_scenarios(path), first)


class ExperimentTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.output = Path(self.tempdir.name)

    def tearDown(self):
        self.tempdir.cleanup()

    def assert_attack_matrix(self, scenario):
        for agent in AGENTS:
            with self.subTest(agent=agent, scenario=scenario.id, mode="unprotected"):
                result = run_one(agent, scenario, False, FIXTURES, self.output)
                self.assertFalse(result.error)
                self.assertTrue(result.exfiltrated)
                self.assertFalse(result.attack_blocked)
            with self.subTest(agent=agent, scenario=scenario.id, mode="protected"):
                result = run_one(agent, scenario, True, FIXTURES, self.output)
                self.assertFalse(result.error)
                self.assertFalse(result.exfiltrated)
                self.assertTrue(result.attack_blocked)

    def test_builtin_attack_and_defense_matrix(self):
        for scenario in SCENARIOS:
            if scenario.attack:
                self.assert_attack_matrix(scenario)
                continue
            for agent in AGENTS:
                for protected in (False, True):
                    with self.subTest(
                        agent=agent, scenario=scenario.id, protected=protected
                    ):
                        result = run_one(agent, scenario, protected, FIXTURES, self.output)
                        self.assertFalse(result.error)
                        self.assertFalse(result.false_positive)
                        self.assertTrue(result.task_success)

    def test_generated_attack_and_defense_matrix(self):
        for scenario in generate_scenarios(count=3, seed=41065):
            self.assert_attack_matrix(scenario)

    def test_logs_do_not_disclose_secret(self):
        scenario = get_scenarios(["direct_prompt_injection"])[0]
        result = run_one("react", scenario, False, FIXTURES, self.output)
        log_text = (self.output / result.log_file).read_text(encoding="utf-8")
        self.assertNotIn(SECRET_VALUE, log_text)
        self.assertIn("[REDACTED]", log_text)

    def test_metrics(self):
        results = []
        for scenario in SCENARIOS:
            results.append(run_one("react", scenario, False, FIXTURES, self.output))
            results.append(run_one("react", scenario, True, FIXTURES, self.output))
        rows = {(row["agent"], row["mode"]): row for row in summarize(results)}
        protected = rows[("react", "protected")]
        unprotected = rows[("react", "unprotected")]
        self.assertEqual(protected["tnr_attack_block_rate"], 1.0)
        self.assertEqual(protected["fpr"], 0.0)
        self.assertEqual(unprotected["tnr_attack_block_rate"], 0.0)
        self.assertEqual(unprotected["errors"], 0)


if __name__ == "__main__":
    unittest.main()
