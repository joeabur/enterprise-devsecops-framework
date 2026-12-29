# Shared rules (`AGENTS.md`)

This is a public security engineering portfolio project that a real team could adopt.

## How to work
- Do only the current task. Then stop and report: files changed, commands run, real output, what is unfinished.
- First save the agreed plan to docs/PLAN.md. Update its checklist after each task.
- Python 3.12, type hints, pytest, ruff, mypy, locked dependencies.
- Every check has a failing fixture, a passing fixture and a test.
- A check that errored or lacked permission is ERROR or NOT_ASSESSED, never PASS.
- Never claim something works without running it. Never weaken or skip a test to make it pass.
- Do not invent APIs, flags or config keys. Check official documentation; if unsure, say so.

## Safety
- Ask before using sudo, installing system packages, touching files outside this folder, creating cloud resources or pushing to a remote.
- No secrets, real account IDs or employer data.
- Read-only by default. Changes to an environment need an explicit --apply flag.
- Scan only local lab targets or systems I have confirmed I own.
- Pin GitHub Actions to commit SHAs and container images to digests.

## Every repo needs
- README with problem, Mermaid architecture diagram, quick start, sample output and limitations.
- Threat model, Dockerfile, CI workflow, LICENSE, SECURITY.md.
- A note on what was tested with mocks and what in a real environment.
