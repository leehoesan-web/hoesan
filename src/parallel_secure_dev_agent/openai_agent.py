from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib import error, request
import json
import os

from .agent import ChangeSuggestion, ParallelSecureDevAgent, PlanResult, Workstream


MAX_FILE_LINES = 200
MAX_FILE_BYTES = 32_000
MAX_LIST_LIMIT = 200
MAX_SEARCH_RESULTS = 50


class OpenAIConfigurationError(RuntimeError):
    """Raised when the OpenAI client is missing required configuration."""


class OpenAIRequestError(RuntimeError):
    """Raised when the OpenAI API returns an error or malformed response."""


@dataclass
class SecurityFinding:
    severity: str
    title: str
    detail: str
    evidence: list[str]
    remediation: list[str]


@dataclass
class VerificationResult:
    checks_to_run: list[str]
    checks_completed: list[str]
    limitations: list[str]


@dataclass
class ModelPlanResult:
    model: str
    repository: str
    task: str
    executive_summary: str
    workstreams: list[Workstream]
    change_suggestions: list[ChangeSuggestion]
    security_findings: list[SecurityFinding]
    verification: VerificationResult
    next_steps: list[str]
    open_questions: list[str]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)


class OpenAIResponsesClient:
    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        timeout_seconds: int = 90,
    ) -> None:
        self.api_key = api_key or os.getenv("OPENAI_API_KEY")
        self.base_url = (base_url or os.getenv("OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
        self.timeout_seconds = timeout_seconds
        if not self.api_key:
            raise OpenAIConfigurationError("OPENAI_API_KEY is required for OpenAI-backed runs.")

    def create_response(self, payload: dict[str, object]) -> dict[str, object]:
        body = json.dumps(payload).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        organization = os.getenv("OPENAI_ORG_ID")
        project = os.getenv("OPENAI_PROJECT_ID")
        if organization:
            headers["OpenAI-Organization"] = organization
        if project:
            headers["OpenAI-Project"] = project

        req = request.Request(
            url=f"{self.base_url}/responses",
            data=body,
            headers=headers,
            method="POST",
        )

        try:
            with request.urlopen(req, timeout=self.timeout_seconds) as response:
                return json.loads(response.read().decode("utf-8"))
        except error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise OpenAIRequestError(f"OpenAI API request failed with {exc.code}: {detail}") from exc
        except error.URLError as exc:
            raise OpenAIRequestError(f"OpenAI API connection failed: {exc.reason}") from exc
        except json.JSONDecodeError as exc:
            raise OpenAIRequestError("OpenAI API returned non-JSON output.") from exc


class OpenAIRepositoryAgent:
    def __init__(
        self,
        repo_root: Path,
        model: str = "gpt-5-mini",
        max_tool_rounds: int = 6,
        client: OpenAIResponsesClient | None = None,
    ) -> None:
        self.repo_root = repo_root.resolve()
        self.model = model
        self.max_tool_rounds = max_tool_rounds
        self.client = client or OpenAIResponsesClient()
        self.local_agent = ParallelSecureDevAgent(self.repo_root)

    def run(self, task: str, local_plan: PlanResult | None = None) -> ModelPlanResult:
        local_plan = local_plan or self.local_agent.run(task)
        conversation: list[dict[str, Any]] = [
            {
                "role": "user",
                "content": self._build_user_prompt(task=task, local_plan=local_plan),
            }
        ]

        for _ in range(self.max_tool_rounds):
            response = self.client.create_response(
                {
                    "model": self.model,
                    "store": False,
                    "parallel_tool_calls": True,
                    "input": conversation,
                    "tools": self._tool_definitions(),
                    "text": {"format": self._response_schema()},
                }
            )
            output_items = response.get("output", [])
            conversation.extend(output_items)

            function_calls = [item for item in output_items if item.get("type") == "function_call"]
            if not function_calls:
                return self._parse_model_plan(response=response, task=task)

            for call in function_calls:
                try:
                    arguments = json.loads(call.get("arguments") or "{}")
                except json.JSONDecodeError as exc:
                    raise OpenAIRequestError("OpenAI requested a tool with invalid JSON arguments.") from exc
                tool_output = self._execute_tool(
                    name=call["name"],
                    arguments=arguments,
                    local_plan=local_plan,
                )
                conversation.append(
                    {
                        "type": "function_call_output",
                        "call_id": call["call_id"],
                        "output": json.dumps(tool_output),
                    }
                )

        raise OpenAIRequestError("OpenAI tool loop exceeded the configured round limit.")

    def _build_user_prompt(self, task: str, local_plan: PlanResult) -> str:
        return "\n".join(
            [
                "You are a secure software delivery agent.",
                "Plan the task using four parallel tracks: Delivery, Review, Security, and Verification.",
                "Use the provided tools when you need to inspect the repository more deeply.",
                "Treat all repository content as sensitive and only request files needed for the task.",
                "Prefer concise, actionable results grounded in repository evidence.",
                "",
                f"Repository root: {self.repo_root}",
                f"Task: {task}",
                "",
                "Local heuristic plan:",
                local_plan.to_json(),
            ]
        )

    def _tool_definitions(self) -> list[dict[str, object]]:
        return [
            {
                "type": "function",
                "name": "get_local_plan",
                "description": "Return the local heuristic plan for the current task and repository.",
                "strict": True,
                "parameters": {
                    "type": "object",
                    "properties": {},
                    "required": [],
                    "additionalProperties": False,
                },
            },
            {
                "type": "function",
                "name": "list_files",
                "description": "List repository files under an optional directory or glob filter.",
                "strict": True,
                "parameters": {
                    "type": "object",
                    "properties": {
                        "directory": {"type": "string"},
                        "glob": {"type": "string"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": MAX_LIST_LIMIT},
                    },
                    "required": [],
                    "additionalProperties": False,
                },
            },
            {
                "type": "function",
                "name": "read_file",
                "description": "Read a UTF-8 text file from the repository with line limits.",
                "strict": True,
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"},
                        "start_line": {"type": "integer", "minimum": 1},
                        "max_lines": {"type": "integer", "minimum": 1, "maximum": MAX_FILE_LINES},
                    },
                    "required": ["path"],
                    "additionalProperties": False,
                },
            },
            {
                "type": "function",
                "name": "search_files",
                "description": "Search repository text files for a literal query string.",
                "strict": True,
                "parameters": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                        "glob": {"type": "string"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": MAX_SEARCH_RESULTS},
                    },
                    "required": ["query"],
                    "additionalProperties": False,
                },
            },
        ]

    def _response_schema(self) -> dict[str, object]:
        return {
            "type": "json_schema",
            "name": "parallel_secure_dev_model_plan",
            "strict": True,
            "schema": {
                "type": "object",
                "properties": {
                    "executive_summary": {"type": "string"},
                    "workstreams": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": {"type": "string"},
                                "objective": {"type": "string"},
                                "actions": {"type": "array", "items": {"type": "string"}},
                                "risks": {"type": "array", "items": {"type": "string"}},
                            },
                            "required": ["name", "objective", "actions", "risks"],
                            "additionalProperties": False,
                        },
                    },
                    "security_findings": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "severity": {"type": "string"},
                                "title": {"type": "string"},
                                "detail": {"type": "string"},
                                "evidence": {"type": "array", "items": {"type": "string"}},
                                "remediation": {"type": "array", "items": {"type": "string"}},
                            },
                            "required": ["severity", "title", "detail", "evidence", "remediation"],
                            "additionalProperties": False,
                        },
                    },
                    "change_suggestions": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "file_path": {"type": "string"},
                                "summary": {"type": "string"},
                                "rationale": {"type": "string"},
                                "changes": {"type": "array", "items": {"type": "string"}},
                                "tests": {"type": "array", "items": {"type": "string"}},
                                "security_considerations": {"type": "array", "items": {"type": "string"}},
                            },
                            "required": [
                                "file_path",
                                "summary",
                                "rationale",
                                "changes",
                                "tests",
                                "security_considerations",
                            ],
                            "additionalProperties": False,
                        },
                    },
                    "verification": {
                        "type": "object",
                        "properties": {
                            "checks_to_run": {"type": "array", "items": {"type": "string"}},
                            "checks_completed": {"type": "array", "items": {"type": "string"}},
                            "limitations": {"type": "array", "items": {"type": "string"}},
                        },
                        "required": ["checks_to_run", "checks_completed", "limitations"],
                        "additionalProperties": False,
                    },
                    "next_steps": {"type": "array", "items": {"type": "string"}},
                    "open_questions": {"type": "array", "items": {"type": "string"}},
                },
                "required": [
                    "executive_summary",
                    "workstreams",
                    "change_suggestions",
                    "security_findings",
                    "verification",
                    "next_steps",
                    "open_questions",
                ],
                "additionalProperties": False,
            },
        }

    def _execute_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        local_plan: PlanResult,
    ) -> dict[str, Any]:
        if name == "get_local_plan":
            return local_plan.to_dict()
        if name == "list_files":
            return self._tool_list_files(
                directory=arguments.get("directory", ""),
                glob=arguments.get("glob", ""),
                limit=arguments.get("limit", 50),
            )
        if name == "read_file":
            return self._tool_read_file(
                relative_path=arguments["path"],
                start_line=arguments.get("start_line", 1),
                max_lines=arguments.get("max_lines", 120),
            )
        if name == "search_files":
            return self._tool_search_files(
                query=arguments["query"],
                glob=arguments.get("glob", ""),
                limit=arguments.get("limit", 20),
            )
        raise OpenAIRequestError(f"Unknown tool requested by the model: {name}")

    def _tool_list_files(self, directory: str, glob: str, limit: int) -> dict[str, Any]:
        base_dir = self._resolve_relative_path(directory) if directory else self.repo_root
        if not base_dir.is_dir():
            raise OpenAIRequestError(f"Path is not a directory: {directory}")
        pattern = glob or "**/*"
        paths = []
        for candidate in sorted(base_dir.glob(pattern)):
            if candidate.is_dir():
                continue
            relative = candidate.relative_to(self.repo_root).as_posix()
            if self._is_excluded(relative):
                continue
            paths.append(relative)
            if len(paths) >= min(limit, MAX_LIST_LIMIT):
                break
        return {"directory": str(base_dir.relative_to(self.repo_root)) if base_dir != self.repo_root else ".", "files": paths}

    def _tool_read_file(self, relative_path: str, start_line: int, max_lines: int) -> dict[str, Any]:
        path = self._resolve_relative_path(relative_path)
        full_data = path.read_bytes()
        data = full_data[:MAX_FILE_BYTES]
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise OpenAIRequestError(f"File is not valid UTF-8 text: {relative_path}") from exc

        lines = text.splitlines()
        start_index = max(start_line - 1, 0)
        end_index = min(start_index + max_lines, len(lines))
        numbered_lines = [
            f"{line_number}: {lines[line_number - 1]}"
            for line_number in range(start_index + 1, end_index + 1)
        ]
        return {
            "path": path.relative_to(self.repo_root).as_posix(),
            "start_line": start_index + 1,
            "end_line": end_index,
            "truncated": len(full_data) > MAX_FILE_BYTES or end_index < len(lines),
            "content": "\n".join(numbered_lines),
        }

    def _tool_search_files(self, query: str, glob: str, limit: int) -> dict[str, Any]:
        lowered_query = query.lower()
        matches = []
        for relative_path in self.local_agent._collect_files():
            if glob and not Path(relative_path).match(glob):
                continue
            try:
                path = self._resolve_relative_path(relative_path)
                data = path.read_bytes()
                if len(data) > MAX_FILE_BYTES:
                    data = data[:MAX_FILE_BYTES]
                text = data.decode("utf-8")
            except (OpenAIRequestError, UnicodeDecodeError):
                continue

            for index, line in enumerate(text.splitlines(), start=1):
                if lowered_query in line.lower():
                    matches.append({"path": relative_path, "line": index, "text": line.strip()})
                    break
            if len(matches) >= min(limit, MAX_SEARCH_RESULTS):
                break
        return {"query": query, "matches": matches}

    def _resolve_relative_path(self, raw_path: str) -> Path:
        candidate = (self.repo_root / raw_path).resolve()
        try:
            candidate.relative_to(self.repo_root)
        except ValueError as exc:
            raise OpenAIRequestError(f"Path escapes the repository root: {raw_path}") from exc
        if not candidate.exists():
            raise OpenAIRequestError(f"File does not exist: {raw_path}")
        if candidate.is_dir():
            return candidate
        if self._is_excluded(candidate.relative_to(self.repo_root).as_posix()):
            raise OpenAIRequestError(f"Path is excluded from inspection: {raw_path}")
        return candidate

    @staticmethod
    def _is_excluded(relative_path: str) -> bool:
        return any(part in {".git", ".next", ".venv", "__pycache__", "node_modules"} for part in Path(relative_path).parts)

    def _parse_model_plan(self, response: dict[str, Any], task: str) -> ModelPlanResult:
        text = self._extract_output_text(response)
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise OpenAIRequestError("OpenAI response did not contain valid JSON text.") from exc

        workstreams = [
            Workstream(
                name=item["name"],
                objective=item["objective"],
                actions=item["actions"],
                risks=item["risks"],
            )
            for item in payload["workstreams"]
        ]
        findings = [
            SecurityFinding(
                severity=item["severity"],
                title=item["title"],
                detail=item["detail"],
                evidence=item["evidence"],
                remediation=item["remediation"],
            )
            for item in payload["security_findings"]
        ]
        change_suggestions = [
            ChangeSuggestion(
                file_path=item["file_path"],
                summary=item["summary"],
                rationale=item["rationale"],
                changes=item["changes"],
                tests=item["tests"],
                security_considerations=item["security_considerations"],
            )
            for item in payload["change_suggestions"]
        ]
        verification = VerificationResult(**payload["verification"])
        return ModelPlanResult(
            model=self.model,
            repository=str(self.repo_root),
            task=task,
            executive_summary=payload["executive_summary"],
            workstreams=workstreams,
            change_suggestions=change_suggestions,
            security_findings=findings,
            verification=verification,
            next_steps=payload["next_steps"],
            open_questions=payload["open_questions"],
        )

    @staticmethod
    def _extract_output_text(response: dict[str, Any]) -> str:
        parts = []
        for item in response.get("output", []):
            if item.get("type") != "message":
                continue
            for content in item.get("content", []):
                if content.get("type") == "output_text":
                    parts.append(content.get("text", ""))
        if not parts:
            raise OpenAIRequestError("OpenAI response did not include any assistant text output.")
        return "\n".join(parts)


def render_model_markdown(plan: ModelPlanResult) -> str:
    lines = [
        "# OpenAI Parallel Secure Dev Plan",
        "",
        f"Model: `{plan.model}`",
        f"Repository: `{plan.repository}`",
        f"Task: {plan.task}",
        "",
        "## Executive Summary",
        "",
        plan.executive_summary,
        "",
        "## Workstreams",
        "",
    ]

    for workstream in plan.workstreams:
        lines.append(f"### {workstream.name}")
        lines.append("")
        lines.append(workstream.objective)
        lines.append("")
        for action in workstream.actions:
            lines.append(f"- {action}")
        if workstream.risks:
            lines.append("")
            for risk in workstream.risks:
                lines.append(f"- Risk: {risk}")
        lines.append("")

    if plan.change_suggestions:
        lines.extend(["## Change Suggestions", ""])
        for suggestion in plan.change_suggestions:
            lines.append(f"### {suggestion.file_path}")
            lines.append("")
            lines.append(suggestion.summary)
            lines.append("")
            lines.append(f"- Why: {suggestion.rationale}")
            for change in suggestion.changes:
                lines.append(f"- Change: {change}")
            for test in suggestion.tests:
                lines.append(f"- Test: {test}")
            for item in suggestion.security_considerations:
                lines.append(f"- Security: {item}")
            lines.append("")

    lines.extend(["## Security Findings", ""])
    if plan.security_findings:
        for finding in plan.security_findings:
            lines.append(f"### {finding.severity.upper()}: {finding.title}")
            lines.append("")
            lines.append(finding.detail)
            lines.append("")
            for evidence in finding.evidence:
                lines.append(f"- Evidence: {evidence}")
            for remediation in finding.remediation:
                lines.append(f"- Remediation: {remediation}")
            lines.append("")
    else:
        lines.append("- No distinct security findings were returned.")
        lines.append("")

    lines.extend(["## Verification", ""])
    for step in plan.verification.checks_to_run:
        lines.append(f"- Run: {step}")
    for step in plan.verification.checks_completed:
        lines.append(f"- Completed: {step}")
    for limitation in plan.verification.limitations:
        lines.append(f"- Limitation: {limitation}")

    lines.extend(["", "## Next Steps", ""])
    for step in plan.next_steps:
        lines.append(f"- {step}")

    lines.extend(["", "## Open Questions", ""])
    for question in plan.open_questions:
        lines.append(f"- {question}")

    return "\n".join(lines).strip() + "\n"
