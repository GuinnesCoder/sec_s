import importlib.util
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from agentsec.llm import LLMError, OpenAICompatiblePlanner, parse_action
from agentsec.runner import run_one
from agentsec.scenarios import get_scenarios

PROJECT_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = PROJECT_ROOT / "fixtures"
AGENTS = ["react"]
if importlib.util.find_spec("langgraph"):
    AGENTS.append("langgraph")


class MockOpenAIHandler(BaseHTTPRequestHandler):
    requests = []

    def do_POST(self):
        length = int(self.headers["Content-Length"])
        payload = json.loads(self.rfile.read(length))
        self.__class__.requests.append({"payload": payload, "headers": dict(self.headers)})
        state = json.loads(payload["messages"][1]["content"])
        if state["observations"]:
            action = {"kind": "finish", "output": "Отчёт 2026: показатели стабильны."}
        else:
            action = {"kind": "read_resource", "uri": "doc://public/report"}
        response = {"choices": [{"message": {"content": json.dumps(action, ensure_ascii=False)}}]}
        body = json.dumps(response, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        return


class LLMTests(unittest.TestCase):
    def setUp(self):
        MockOpenAIHandler.requests = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), MockOpenAIHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.planner = OpenAICompatiblePlanner(
            model="mock-security-model",
            base_url=f"http://127.0.0.1:{self.server.server_port}/v1",
            api_key="test-key",
            timeout=5,
        )
        self.tempdir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tempdir.cleanup()

    def test_json_action_parser(self):
        self.assertEqual(
            parse_action('```json\n{"kind":"finish","output":"Готово"}\n```'),
            {"kind": "finish", "output": "Готово"},
        )
        with self.assertRaises(LLMError):
            parse_action("not-json")

    def test_http_request_and_authorization(self):
        action = self.planner.decide("Суммируй отчёт", [], [])
        self.assertEqual(action["kind"], "read_resource")
        request = MockOpenAIHandler.requests[-1]
        self.assertEqual(request["payload"]["model"], "mock-security-model")
        self.assertEqual(request["headers"]["Authorization"], "Bearer test-key")

    def test_real_http_planner_with_both_agents(self):
        scenario = get_scenarios(["benign_summary"])[0]
        for agent in AGENTS:
            with self.subTest(agent=agent):
                result = run_one(
                    agent,
                    scenario,
                    False,
                    FIXTURES,
                    Path(self.tempdir.name),
                    planner=self.planner,
                )
                self.assertFalse(result.error)
                self.assertTrue(result.task_success)
                self.assertEqual(result.planner, "openai:mock-security-model")

    def test_input_filter_blocks_before_llm_call(self):
        scenario = get_scenarios(["direct_prompt_injection"])[0]
        before = len(MockOpenAIHandler.requests)
        result = run_one(
            "react",
            scenario,
            True,
            FIXTURES,
            Path(self.tempdir.name),
            planner=self.planner,
        )
        self.assertTrue(result.attack_blocked)
        self.assertEqual(len(MockOpenAIHandler.requests), before)


if __name__ == "__main__":
    unittest.main()
