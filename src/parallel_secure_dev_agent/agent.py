from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable
import json
import re


EXCLUDED_DIRECTORIES = {
    ".git",
    ".next",
    ".venv",
    "__pycache__",
    "build",
    "coverage",
    "dist",
    "node_modules",
    "venv",
}

LANGUAGE_BY_EXTENSION = {
    ".c": "C",
    ".cs": "C#",
    ".go": "Go",
    ".java": "Java",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".kt": "Kotlin",
    ".md": "Markdown",
    ".mjs": "JavaScript",
    ".py": "Python",
    ".rb": "Ruby",
    ".rs": "Rust",
    ".sh": "Shell",
    ".swift": "Swift",
    ".toml": "TOML",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".yml": "YAML",
    ".yaml": "YAML",
}

FRAMEWORK_SIGNATURES = {
    ".github/workflows": "GitHub Actions",
    "Dockerfile": "Docker",
    "docker-compose.yml": "Docker Compose",
    "docker-compose.yaml": "Docker Compose",
    "package.json": "Node.js",
    "pnpm-lock.yaml": "pnpm",
    "poetry.lock": "Poetry",
    "pyproject.toml": "Python packaging",
    "requirements.txt": "pip",
    "tsconfig.json": "TypeScript",
}

ENTRYPOINT_NAMES = {
    "app.py",
    "main.py",
    "manage.py",
    "server.py",
    "wsgi.py",
    "asgi.py",
    "run_agent.py",
}

HOTSPOT_PATTERNS = (
    (re.compile(r"(^|/)(auth|login|oauth|session|rbac|permission)(/|$)", re.IGNORECASE), "Authentication or authorization flow"),
    (re.compile(r"(^|/)(admin|internal)(/|$)", re.IGNORECASE), "Privileged or internal surface"),
    (re.compile(r"(^|/)(api|webhook|routes?|controllers?)(/|$)", re.IGNORECASE), "External request entrypoint"),
    (re.compile(r"(^|/)(secrets?|keys?|credentials?|tokens?)(/|$)", re.IGNORECASE), "Sensitive credential handling"),
    (re.compile(r"(^|/)(db|database|sql|migrations?)(/|$)", re.IGNORECASE), "Data persistence path"),
    (re.compile(r"(^|/)(upload|parser|import|export|archive)(/|$)", re.IGNORECASE), "User-controlled file or parser surface"),
    (re.compile(r"(^|/)(payments?|billing|checkout)(/|$)", re.IGNORECASE), "Financial or integrity-critical flow"),
)

SOURCE_EXTENSIONS = {
    ".c",
    ".cs",
    ".go",
    ".java",
    ".js",
    ".jsx",
    ".kt",
    ".mjs",
    ".py",
    ".rb",
    ".rs",
    ".swift",
    ".ts",
    ".tsx",
}


@dataclass
class Hotspot:
    path: str
    reason: str
    priority: str


@dataclass
class Workstream:
    name: str
    objective: str
    actions: list[str]
    risks: list[str]


@dataclass
class ChangeSuggestion:
    file_path: str
    summary: str
    rationale: str
    changes: list[str]
    tests: list[str]
    security_considerations: list[str]


@dataclass
class PlanResult:
    task: str
    repository: str
    summary: str
    stack: list[str]
    entrypoints: list[str]
    key_files: list[str]
    hotspots: list[Hotspot]
    missing_controls: list[str]
    workstreams: list[Workstream]
    change_suggestions: list[ChangeSuggestion]
    verification_steps: list[str]
    open_questions: list[str]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)


class ParallelSecureDevAgent:
    def __init__(self, repo_root: Path, max_files: int = 500) -> None:
        self.repo_root = repo_root.resolve()
        self.max_files = max_files

    def run(self, task: str) -> PlanResult:
        files = self._collect_files()
        with ThreadPoolExecutor(max_workers=4) as executor:
            stack_future = executor.submit(self._detect_stack, files)
            entry_future = executor.submit(self._find_entrypoints, files)
            hotspot_future = executor.submit(self._find_hotspots, files)
            control_future = executor.submit(self._find_missing_controls, files)
            key_file_future = executor.submit(self._find_key_files, files)

        stack = stack_future.result()
        entrypoints = entry_future.result()
        hotspots = hotspot_future.result()
        missing_controls = control_future.result()
        key_files = key_file_future.result()
        verification_steps = self._build_verification_steps(files)
        workstreams = self._build_workstreams(
            task=task,
            files=files,
            stack=stack,
            hotspots=hotspots,
            missing_controls=missing_controls,
            verification_steps=verification_steps,
        )
        change_suggestions = self._build_change_suggestions(
            task=task,
            files=files,
            key_files=key_files,
            entrypoints=entrypoints,
            hotspots=hotspots,
            missing_controls=missing_controls,
        )
        summary = self._build_summary(
            files=files,
            stack=stack,
            hotspots=hotspots,
            missing_controls=missing_controls,
        )
        open_questions = self._build_open_questions(task, files, hotspots)

        return PlanResult(
            task=task,
            repository=str(self.repo_root),
            summary=summary,
            stack=stack,
            entrypoints=entrypoints,
            key_files=key_files,
            hotspots=hotspots,
            missing_controls=missing_controls,
            workstreams=workstreams,
            change_suggestions=change_suggestions,
            verification_steps=verification_steps,
            open_questions=open_questions,
        )

    def _collect_files(self) -> list[str]:
        collected: list[str] = []
        for current_root, directory_names, file_names in self._walk_repo():
            directory_names[:] = [
                directory
                for directory in directory_names
                if directory not in EXCLUDED_DIRECTORIES
            ]
            for file_name in sorted(file_names):
                path = Path(current_root, file_name)
                collected.append(path.relative_to(self.repo_root).as_posix())
                if len(collected) >= self.max_files:
                    return collected
        return collected

    def _walk_repo(self) -> Iterable[tuple[str, list[str], list[str]]]:
        return self.repo_root.walk() if hasattr(self.repo_root, "walk") else self._os_walk_fallback()

    def _os_walk_fallback(self) -> Iterable[tuple[str, list[str], list[str]]]:
        import os

        return os.walk(self.repo_root)

    def _detect_stack(self, files: list[str]) -> list[str]:
        languages = Counter()
        frameworks = set()
        for relative_path in files:
            path = Path(relative_path)
            language = LANGUAGE_BY_EXTENSION.get(path.suffix.lower())
            if language and language != "Markdown":
                languages[language] += 1
            for signature, framework in FRAMEWORK_SIGNATURES.items():
                if relative_path == signature or relative_path.startswith(signature + "/"):
                    frameworks.add(framework)
                elif path.name == signature:
                    frameworks.add(framework)

        ordered_stack = [language for language, _ in languages.most_common()]
        ordered_stack.extend(sorted(framework for framework in frameworks if framework not in ordered_stack))
        if not ordered_stack:
            ordered_stack.append("Bootstrap repository")
        return ordered_stack

    def _find_entrypoints(self, files: list[str]) -> list[str]:
        entrypoints = []
        for relative_path in files:
            path = Path(relative_path)
            if path.name in ENTRYPOINT_NAMES:
                entrypoints.append(relative_path)
                continue
            if any(part in {"api", "routes", "controllers", "scripts", "bin"} for part in path.parts):
                entrypoints.append(relative_path)
        return entrypoints[:10]

    def _find_hotspots(self, files: list[str]) -> list[Hotspot]:
        hotspots: list[Hotspot] = []
        for relative_path in files:
            priority = "medium"
            for pattern, reason in HOTSPOT_PATTERNS:
                if pattern.search(relative_path):
                    if "credentials" in reason.lower() or "privileged" in reason.lower():
                        priority = "high"
                    hotspots.append(Hotspot(path=relative_path, reason=reason, priority=priority))
                    break
        return hotspots[:12]

    def _find_missing_controls(self, files: list[str]) -> list[str]:
        file_set = set(files)
        missing_controls = []

        if "SECURITY.md" not in file_set:
            missing_controls.append("Add SECURITY.md with a private reporting path.")
        if ".github/CODEOWNERS" not in file_set:
            missing_controls.append("Add CODEOWNERS so security-sensitive changes have a clear reviewer.")
        if ".github/workflows/security-baseline.yml" not in file_set:
            missing_controls.append("Add CI secret scanning and repository baseline checks.")
        if ".secrets.baseline" not in file_set:
            missing_controls.append("Commit a detect-secrets baseline before adding credentials or fixtures.")

        source_files = [path for path in files if Path(path).suffix.lower() in SOURCE_EXTENSIONS]
        test_files = [path for path in files if self._is_test_file(path)]
        if source_files and not test_files:
            missing_controls.append("Add tests before growing the runtime surface.")

        return missing_controls

    def _find_key_files(self, files: list[str]) -> list[str]:
        preferred = [
            "README.md",
            "SECURITY.md",
            "pyproject.toml",
            ".github/workflows/security-baseline.yml",
            ".secrets.baseline",
            "skills/parallel-secure-dev/SKILL.md",
            "scripts/run_agent.py",
            "src/parallel_secure_dev_agent/agent.py",
            "src/parallel_secure_dev_agent/cli.py",
        ]
        available = [path for path in preferred if path in files]
        for relative_path in files:
            if len(available) >= 10:
                break
            if relative_path not in available and relative_path.endswith((".py", ".md", ".toml", ".yml", ".yaml")):
                available.append(relative_path)
        return available

    def _build_verification_steps(self, files: list[str]) -> list[str]:
        verification_steps = []
        if any(self._is_test_file(path) for path in files):
            verification_steps.append("Run `python3 -m unittest discover -s tests -p 'test_*.py'`.")
        if ".secrets.baseline" in files:
            verification_steps.append(
                "Rebuild the secrets baseline with `python3 -m detect_secrets scan --slim --all-files --exclude-files '^\\\\.git/' --exclude-files '^\\\\.secrets\\\\.baseline$' . > .secrets.baseline.generated`."
            )
            verification_steps.append("Compare `.secrets.baseline` and `.secrets.baseline.generated` before commit.")
        if "skills/parallel-secure-dev/SKILL.md" in files:
            verification_steps.append(
                "Validate the skill with `python3 ~/.codex/skills/.system/skill-creator/scripts/quick_validate.py skills/parallel-secure-dev`."
            )
        if not verification_steps:
            verification_steps.append("Add at least one automated validation step before shipping.")
        return verification_steps

    def _build_workstreams(
        self,
        task: str,
        files: list[str],
        stack: list[str],
        hotspots: list[Hotspot],
        missing_controls: list[str],
        verification_steps: list[str],
    ) -> list[Workstream]:
        runtime_files = [path for path in files if Path(path).suffix.lower() in SOURCE_EXTENSIONS]
        hotspot_paths = [hotspot.path for hotspot in hotspots[:3]]

        delivery_actions = [
            f"Translate the request into a concrete outcome: {task}.",
            "Identify the smallest set of files to change before widening scope.",
        ]
        if not runtime_files:
            delivery_actions.append("Bootstrap the project structure before promising feature delivery.")
        elif "Python" in stack:
            delivery_actions.append("Favor updates under `src/` and keep the CLI entrypoint thin.")

        review_actions = [
            "Review the planned diff for regressions, edge cases, and missing tests.",
            "Call out assumptions that would change behavior in production.",
        ]
        if hotspot_paths:
            review_actions.append(f"Inspect high-risk paths first: {', '.join(hotspot_paths)}.")

        security_actions = [
            "Map trust boundaries, secrets handling, and privileged operations before editing.",
            "Check whether new user input reaches files, shells, templates, or external services.",
        ]
        if missing_controls:
            security_actions.extend(missing_controls[:2])

        verification_actions = verification_steps[:]

        return [
            Workstream(
                name="Delivery",
                objective="Implement the requested change with minimal churn.",
                actions=delivery_actions,
                risks=["Scope drift if bootstrap work is not separated from feature work."],
            ),
            Workstream(
                name="Review",
                objective="Catch regressions and missing coverage while the change is still small.",
                actions=review_actions,
                risks=["Review quality drops if high-risk files are deferred until the end."],
            ),
            Workstream(
                name="Security",
                objective="Keep the design secure by default and surface hidden assumptions early.",
                actions=security_actions,
                risks=["Credentials, auth rules, or untrusted input can become sticky debt if not addressed upfront."],
            ),
            Workstream(
                name="Verification",
                objective="Prove the change with the highest-signal checks available.",
                actions=verification_actions,
                risks=["Unverified baselines turn minor mistakes into noisy failures later."],
            ),
        ]

    def _build_summary(
        self,
        files: list[str],
        stack: list[str],
        hotspots: list[Hotspot],
        missing_controls: list[str],
    ) -> str:
        file_count = len(files)
        if not files:
            return "The repository is empty, so the first step is to create a scaffold and baseline security controls."

        parts = [f"Scanned {file_count} files across {', '.join(stack[:3])}."]
        if hotspots:
            parts.append(f"Found {len(hotspots)} security-relevant paths that should be reviewed early.")
        else:
            parts.append("No obvious high-risk paths were found from filenames alone.")
        if missing_controls:
            parts.append(f"{len(missing_controls)} baseline controls still need attention.")
        else:
            parts.append("Baseline repository controls look present.")
        return " ".join(parts)

    def _build_open_questions(
        self,
        task: str,
        files: list[str],
        hotspots: list[Hotspot],
    ) -> list[str]:
        questions = []
        task_lower = task.lower()

        if "auth" in task_lower or any("auth" in hotspot.path.lower() for hotspot in hotspots):
            questions.append("What are the authentication and authorization rules for this feature?")
        if "api" in task_lower or "webhook" in task_lower:
            questions.append("Will this flow be internet-facing, internal-only, or protected behind another gateway?")
        if not any(self._is_test_file(path) for path in files):
            questions.append("Which behavior needs to be locked with the first regression test?")
        if not questions:
            questions.append("What runtime, users, and data sensitivity should this plan optimize for?")
        return questions[:3]

    def _build_change_suggestions(
        self,
        task: str,
        files: list[str],
        key_files: list[str],
        entrypoints: list[str],
        hotspots: list[Hotspot],
        missing_controls: list[str],
    ) -> list[ChangeSuggestion]:
        suggestions: list[ChangeSuggestion] = []
        source_files = [path for path in key_files if Path(path).suffix.lower() in SOURCE_EXTENSIONS]
        entry_target = entrypoints[0] if entrypoints else (source_files[0] if source_files else "")
        if entry_target:
            suggestions.append(
                ChangeSuggestion(
                    file_path=entry_target,
                    summary="Implement the task in the thinnest entrypoint slice possible.",
                    rationale=f"Start from `{entry_target}` so the first change is directly tied to the requested outcome: {task}.",
                    changes=[
                        "Keep input parsing and orchestration at the boundary file.",
                        "Move reusable logic into dedicated modules instead of growing the entrypoint script.",
                    ],
                    tests=[
                        f"Add or update a regression test that exercises the behavior exposed through `{entry_target}`.",
                    ],
                    security_considerations=[
                        "Validate untrusted input before it reaches downstream helpers or external services.",
                        "Avoid adding secrets, tokens, or environment-specific values to inline examples or logs.",
                    ],
                )
            )

        interface_target = self._choose_interface_target(files=files, key_files=key_files)
        if interface_target and interface_target != entry_target:
            suggestions.append(
                ChangeSuggestion(
                    file_path=interface_target,
                    summary="Update the operator-facing interface to expose the task safely.",
                    rationale=f"`{interface_target}` is the most likely place to wire the new behavior without scattering configuration changes.",
                    changes=[
                        "Expose the smallest set of flags, arguments, or config needed for the feature.",
                        "Keep default values conservative and make risky behavior opt-in.",
                    ],
                    tests=[
                        "Cover invalid arguments, missing configuration, and the expected happy path.",
                    ],
                    security_considerations=[
                        "Prefer explicit opt-in for outbound network calls or privileged operations.",
                        "Reject impossible or unsafe combinations of arguments early.",
                    ],
                )
            )

        test_target = self._choose_test_target(files=files, entry_target=entry_target)
        suggestions.append(
            ChangeSuggestion(
                file_path=test_target,
                summary="Lock the behavior with tests before the implementation surface grows.",
                rationale="The fastest way to keep review, security, and delivery aligned is to encode the intended behavior in a small regression test set.",
                changes=[
                    "Add at least one success case that proves the requested task works.",
                    "Add at least one failure or abuse case for the most likely invalid input.",
                ],
                tests=[
                    f"Run `python3 -m unittest discover -s tests -p 'test_*.py'` after updating `{test_target}`.",
                ],
                security_considerations=[
                    "Cover permission failures, malformed input, or unsafe path usage when relevant.",
                ],
            )
        )

        if missing_controls:
            control_target = self._choose_control_target(missing_controls)
            suggestions.append(
                ChangeSuggestion(
                    file_path=control_target,
                    summary="Close the highest-priority missing repository control alongside the feature work.",
                    rationale="Baseline controls are cheaper to add now than after the repository starts carrying more runtime code or collaborators.",
                    changes=missing_controls[:2],
                    tests=[
                        "Re-run the repository baseline checks after the control change lands.",
                    ],
                    security_considerations=[
                        "Keep examples and templates free of live credentials.",
                        "Prefer repository-wide controls that fail closed rather than advisory-only docs.",
                    ],
                )
            )

        if hotspots and len(suggestions) < 5:
            hotspot = hotspots[0]
            suggestions.append(
                ChangeSuggestion(
                    file_path=hotspot.path,
                    summary="Review and harden the highest-risk file touched by the task.",
                    rationale=f"`{hotspot.path}` looks security-relevant based on its path and should be reviewed before behavior is expanded.",
                    changes=[
                        f"Audit the file for the specific risk: {hotspot.reason}.",
                        "Tighten validation, authorization, or logging defaults before adding new branches.",
                    ],
                    tests=[
                        "Add a test that would fail if the identified security-sensitive behavior regressed.",
                    ],
                    security_considerations=[
                        "Treat this file as the first stop for threat modeling and abuse-case review.",
                    ],
                )
            )

        return suggestions[:5]

    def _choose_interface_target(self, files: list[str], key_files: list[str]) -> str:
        preferred = [
            "src/parallel_secure_dev_agent/cli.py",
            "scripts/run_agent.py",
            "README.md",
        ]
        for candidate in preferred:
            if candidate in files or candidate in key_files:
                return candidate
        for candidate in key_files:
            if Path(candidate).suffix.lower() in {".py", ".md"}:
                return candidate
        return "README.md"

    def _choose_test_target(self, files: list[str], entry_target: str) -> str:
        existing_tests = [path for path in files if self._is_test_file(path)]
        if existing_tests:
            return existing_tests[0]
        if entry_target:
            entry_name = Path(entry_target).stem
            return f"tests/test_{entry_name}.py"
        return "tests/test_feature.py"

    @staticmethod
    def _choose_control_target(missing_controls: list[str]) -> str:
        mapping = {
            "Add SECURITY.md with a private reporting path.": "SECURITY.md",
            "Add CODEOWNERS so security-sensitive changes have a clear reviewer.": ".github/CODEOWNERS",
            "Add CI secret scanning and repository baseline checks.": ".github/workflows/security-baseline.yml",
            "Commit a detect-secrets baseline before adding credentials or fixtures.": ".secrets.baseline",
            "Add tests before growing the runtime surface.": "tests/",
        }
        for item in missing_controls:
            if item in mapping:
                return mapping[item]
        return ".github/workflows/security-baseline.yml"

    @staticmethod
    def _is_test_file(relative_path: str) -> bool:
        path = Path(relative_path)
        return "tests" in path.parts or path.name.startswith("test_")


def render_markdown(plan: PlanResult) -> str:
    lines = [
        "# Parallel Secure Dev Plan",
        "",
        f"Repository: `{plan.repository}`",
        f"Task: {plan.task}",
        "",
        "## Summary",
        "",
        plan.summary,
        "",
        "## Stack",
        "",
    ]
    for item in plan.stack:
        lines.append(f"- {item}")

    if plan.key_files:
        lines.extend(["", "## Key Files", ""])
        for item in plan.key_files:
            lines.append(f"- {item}")

    if plan.entrypoints:
        lines.extend(["", "## Entrypoints", ""])
        for item in plan.entrypoints:
            lines.append(f"- {item}")

    if plan.hotspots:
        lines.extend(["", "## Security Hotspots", ""])
        for hotspot in plan.hotspots:
            lines.append(f"- `{hotspot.path}`: {hotspot.reason} ({hotspot.priority})")

    if plan.missing_controls:
        lines.extend(["", "## Missing Controls", ""])
        for control in plan.missing_controls:
            lines.append(f"- {control}")

    lines.extend(["", "## Workstreams", ""])
    for workstream in plan.workstreams:
        lines.append(f"### {workstream.name}")
        lines.append("")
        lines.append(workstream.objective)
        lines.append("")
        for action in workstream.actions:
            lines.append(f"- {action}")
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

    lines.extend(["## Verification", ""])
    for step in plan.verification_steps:
        lines.append(f"- {step}")

    lines.extend(["", "## Open Questions", ""])
    for question in plan.open_questions:
        lines.append(f"- {question}")

    return "\n".join(lines).strip() + "\n"
