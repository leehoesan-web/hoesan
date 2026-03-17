from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from parallel_secure_dev_agent.agent import ParallelSecureDevAgent, render_markdown
from parallel_secure_dev_agent.openai_agent import (
    OpenAIConfigurationError,
    OpenAIRepositoryAgent,
    render_model_markdown,
)


class FakeResponsesClient:
    def __init__(self, responses):
        self._responses = list(responses)
        self.payloads = []

    def create_response(self, payload):
        self.payloads.append(payload)
        return self._responses.pop(0)


class ParallelSecureDevAgentTests(unittest.TestCase):
    def test_detects_python_stack_and_verification_steps(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "src" / "app.py").write_text("print('hello')\n", encoding="utf-8")
            (root / "tests" / "test_app.py").write_text(
                "import unittest\n\n\nclass AppTests(unittest.TestCase):\n    pass\n",
                encoding="utf-8",
            )
            (root / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
            (root / ".secrets.baseline").write_text("{\"results\": {}}\n", encoding="utf-8")

            plan = ParallelSecureDevAgent(root).run("Build a secure Python CLI")

            self.assertIn("Python", plan.stack)
            self.assertTrue(any("unittest" in step for step in plan.verification_steps))
            self.assertTrue(any("src/app.py" == path for path in plan.entrypoints))
            self.assertTrue(plan.change_suggestions)

    def test_flags_security_hotspots_and_missing_controls(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "auth").mkdir()
            (root / "api").mkdir()
            (root / "auth" / "login.py").write_text("def login():\n    return True\n", encoding="utf-8")
            (root / "api" / "webhook.py").write_text("def handle():\n    return True\n", encoding="utf-8")

            plan = ParallelSecureDevAgent(root).run("Review auth flow")
            markdown = render_markdown(plan)

            self.assertTrue(any("Authentication" in hotspot.reason for hotspot in plan.hotspots))
            self.assertTrue(any("SECURITY.md" in item for item in plan.missing_controls))
            self.assertIn("Security Hotspots", markdown)

    def test_openai_repository_agent_uses_tool_loop_and_renders_markdown(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("print('hello')\n", encoding="utf-8")
            (root / "README.md").write_text("# demo\n", encoding="utf-8")
            (root / "SECURITY.md").write_text("# security\n", encoding="utf-8")
            (root / ".secrets.baseline").write_text("{\"results\": {}}\n", encoding="utf-8")

            final_json = {
                "executive_summary": "The repository is small and ready for a secure first feature.",
                "workstreams": [
                    {
                        "name": "Delivery",
                        "objective": "Implement the first feature safely.",
                        "actions": ["Start with the CLI entrypoint."],
                        "risks": ["Feature scope can drift without tests."],
                    }
                ],
                "security_findings": [
                    {
                        "severity": "low",
                        "title": "No app tests yet",
                        "detail": "The repository needs a regression test before feature growth.",
                        "evidence": ["src/app.py exists without a matching test file."],
                        "remediation": ["Add the first unit test with the feature work."],
                    }
                ],
                "change_suggestions": [
                    {
                        "file_path": "src/app.py",
                        "summary": "Add the first secure feature slice.",
                        "rationale": "The main application module should stay small and explicit.",
                        "changes": ["Extract reusable logic into a helper module."],
                        "tests": ["Add a unit test for the first feature path."],
                        "security_considerations": ["Validate inputs before branching on them."],
                    }
                ],
                "verification": {
                    "checks_to_run": ["python3 -m unittest discover -s tests -p 'test_*.py'"],
                    "checks_completed": [],
                    "limitations": ["No runtime feature code exists yet."],
                },
                "next_steps": ["Add the first feature module."],
                "open_questions": ["What user flow should be implemented first?"],
            }
            fake_client = FakeResponsesClient(
                [
                    {
                        "output": [
                            {
                                "type": "function_call",
                                "name": "read_file",
                                "call_id": "call_1",
                                "arguments": "{\"path\":\"README.md\",\"start_line\":1,\"max_lines\":20}",
                            }
                        ]
                    },
                    {
                        "output": [
                            {
                                "type": "message",
                                "content": [
                                    {
                                        "type": "output_text",
                                        "text": json.dumps(final_json),
                                    }
                                ],
                            }
                        ]
                    },
                ]
            )

            agent = OpenAIRepositoryAgent(root, client=fake_client)
            plan = agent.run("Prepare the first secure milestone")
            markdown = render_model_markdown(plan)

            self.assertEqual(plan.executive_summary, final_json["executive_summary"])
            self.assertEqual(plan.workstreams[0].name, "Delivery")
            self.assertEqual(plan.change_suggestions[0].file_path, "src/app.py")
            self.assertIn("OpenAI Parallel Secure Dev Plan", markdown)
            self.assertEqual(fake_client.payloads[0]["store"], False)

    def test_openai_repository_agent_requires_api_key_by_default(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            with patch.dict("os.environ", {}, clear=True):
                with self.assertRaises(OpenAIConfigurationError):
                    OpenAIRepositoryAgent(root)


if __name__ == "__main__":
    unittest.main()
