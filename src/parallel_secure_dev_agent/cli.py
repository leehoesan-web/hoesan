from __future__ import annotations

from argparse import ArgumentParser
from pathlib import Path
import sys

from .agent import ParallelSecureDevAgent, render_markdown
from .openai_agent import (
    OpenAIConfigurationError,
    OpenAIRepositoryAgent,
    OpenAIRequestError,
    render_model_markdown,
)


def build_parser() -> ArgumentParser:
    parser = ArgumentParser(
        prog="parallel-secure-dev-agent",
        description="Plan delivery, review, security, and verification workstreams in parallel.",
    )
    parser.add_argument("--task", required=True, help="Task or goal to plan against.")
    parser.add_argument(
        "--repo",
        default=".",
        help="Repository root to inspect. Defaults to the current directory.",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format.",
    )
    parser.add_argument(
        "--output",
        help="Optional output path. If omitted, print to stdout.",
    )
    parser.add_argument(
        "--max-files",
        type=int,
        default=500,
        help="Maximum number of files to scan.",
    )
    parser.add_argument(
        "--use-openai",
        action="store_true",
        help="Use the OpenAI Responses API with local repo tools for a model-assisted plan.",
    )
    parser.add_argument(
        "--model",
        default="gpt-5-mini",
        help="OpenAI model to use when --use-openai is enabled.",
    )
    parser.add_argument(
        "--max-tool-rounds",
        type=int,
        default=6,
        help="Maximum tool-calling rounds for OpenAI-assisted runs.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.exists():
        parser.error(f"Repository path does not exist: {repo}")
    if not repo.is_dir():
        parser.error(f"Repository path is not a directory: {repo}")
    if args.max_files < 1:
        parser.error("--max-files must be at least 1")
    if args.max_tool_rounds < 1:
        parser.error("--max-tool-rounds must be at least 1")

    agent = ParallelSecureDevAgent(repo_root=repo, max_files=args.max_files)
    plan = agent.run(task=args.task)
    if args.use_openai:
        try:
            openai_agent = OpenAIRepositoryAgent(
                repo_root=repo,
                model=args.model,
                max_tool_rounds=args.max_tool_rounds,
            )
            model_plan = openai_agent.run(task=args.task, local_plan=plan)
        except (OpenAIConfigurationError, OpenAIRequestError) as exc:
            parser.exit(2, f"{exc}\n")
        output = model_plan.to_json() if args.format == "json" else render_model_markdown(model_plan)
    else:
        output = plan.to_json() if args.format == "json" else render_markdown(plan)

    if args.output:
        output_path = Path(args.output).resolve()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
