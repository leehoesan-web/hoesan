# hoesan

This repository now includes both a Codex skill and a runnable Python agent scaffold for parallel delivery, review, security, and verification planning.

## What is here

- `skills/parallel-secure-dev`: the Codex skill for multi-track implementation and security review.
- `src/parallel_secure_dev_agent`: the Python agent package.
- `scripts/run_agent.py`: the local CLI entrypoint.
- `tests/`: unit tests for the agent scaffold.
- `SECURITY.md`: vulnerability reporting guidance.
- `.github/workflows/`: repository security and test automation.

## Run the Agent

Use the repo-local runner without installing the package:

```bash
python3 scripts/run_agent.py \
  --task "Build a secure webhook ingestion flow" \
  --repo . \
  --format markdown
```

Both local mode and OpenAI-assisted mode return:

- parallel workstreams for delivery, review, security, and verification
- file-level change suggestions with tests and security considerations

Run the OpenAI-assisted mode:

```bash
export OPENAI_API_KEY="your_api_key_here"  # pragma: allowlist secret

python3 scripts/run_agent.py \
  --task "Review the repository and propose a secure first implementation milestone" \
  --repo . \
  --use-openai \
  --model gpt-5-mini \
  --format markdown
```

The OpenAI-assisted mode sends the task, the local heuristic plan, and only the file snippets the model explicitly requests through the built-in repo tools. Requests are sent with `store: false`.

Write the plan to a file:

```bash
python3 scripts/run_agent.py \
  --task "Review the current repository and propose the next secure delivery steps" \
  --repo . \
  --format markdown \
  --output reports/initial-plan.md
```

## Local Verification

Run the tests:

```bash
python3 -m unittest discover -s tests -p 'test_*.py'
```

Rebuild the secret baseline:

```bash
python3 -m detect_secrets scan \
  --slim \
  --all-files \
  --exclude-files '^\.git/' \
  --exclude-files '^\.secrets\.baseline$' \
  . > .secrets.baseline.generated
```

## Environment

Copy [.env.example](/Users/leehoesan/무제%20폴더/.env.example) and set `OPENAI_API_KEY` before using `--use-openai`.

## Install the Codex Skill from GitHub

After this repository is pushed to GitHub, install the repository copy of the skill with:

```bash
python3 ~/.codex/skills/.system/skill-installer/scripts/install-skill-from-github.py \
  --repo leehoesan-web/hoesan \
  --path skills/parallel-secure-dev
```

Restart Codex after installation so the new skill is loaded.

## Example Use in Codex

- `$parallel-secure-dev 이 기능을 구현하고 동시에 보안 검토와 회귀 리뷰까지 같이 해줘`
- `$parallel-secure-dev 저장소를 병렬 트랙으로 분석하고 남은 보안 리스크를 정리해줘`
