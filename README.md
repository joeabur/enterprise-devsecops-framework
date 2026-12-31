# enterprise-devsecops-framework

One reusable, fail-closed DevSecOps gate for repositories that would otherwise
copy the same security jobs into every pipeline and let them drift. Thresholds,
required checks, supply-chain requirements and time-boxed exceptions live in a
single policy file; scanners only collect evidence. A Python gate normalises
the evidence, an OPA policy makes the decision, and one Markdown/JSON summary
is published as a CI artifact.

> **Status:** complete. Prompts B–D are built and verified: the reusable
> GitHub workflow, demo app, Python gate, OPA policy, pin checker, tests,
> equivalent GitLab CI templates, proof branches, and real GitHub-hosted
> Actions runs (including GHCR pushes and Cosign keyless sign/verify). The
> clean baseline passes; the four proof branches fail at the intended gate
> check. Real results are in [`docs/PROOF.md`](docs/PROOF.md). `main` is
> protected by the `protect-main` ruleset: changes require a PR and passing
> `security / gate` plus repo CI checks. The GitLab templates validate locally
> and include GitLab OIDC (`id_tokens`, audience `sigstore`) keyless signing
> with pinned Cosign; the shared policy trusts both GitHub Actions and
> GitLab.com signers. A real GitLab runner run and real GitLab signing remain
> **NOT_ASSESSED**; see [What was verified](#what-was-verified).

## Problem it solves

Copy-pasted security pipelines typically fail in the same ways:

- scanner crashes or missing reports are treated as success (`continue-on-error`,
  `|| true`);
- each repository has its own thresholds, and they drift;
- actions use mutable tags (`@v4`) and images use `:latest`;
- exceptions have no owner, reason or expiry and are never removed;
- unsigned or wrong-identity images are accepted by deploy gates;
- workflows grant `write-all` to every job.

This repository fixes those with one policy file, fail-closed parsing, OPA
decisions, digest/SHA pinning enforced by a checker, minimal per-job token
permissions and a summary that lists applied and expired exceptions.

## Architecture

```mermaid
flowchart LR
  subgraph Inputs
    REPO[Repository source]
    IMG[Container image @sha256 digest]
    TF[Terraform / Dockerfile]
  end

  subgraph "Pinned scanner jobs (GitHub Actions / GitLab CI)"
    GL[Gitleaks<br/>secret] --> WRAP[run_scanner.py / .sh<br/>exit + stdout + stderr]
    SG[Semgrep<br/>SAST] --> WRAP
    TFS[Trivy fs<br/>SCA] --> WRAP
    TCF[Trivy config<br/>IaC] --> WRAP
    TIM[Trivy image<br/>container] --> WRAP
    SY[Syft<br/>CycloneDX SBOM] --> WRAP
  end

  REPO --> GL
  REPO --> SG
  REPO --> TFS
  TF --> TCF
  IMG --> TIM
  IMG --> SY

  WRAP --> ART[(per-job artifacts)]
  ART --> NORM[Python normalisers<br/>fail-closed]
  NORM -->|normalised findings +<br/>SBOM + signature status| OPA[OPA gate.rego<br/>thresholds, exceptions,<br/>supply chain]
  POL[(policy/security-gates.yaml)] --> NORM
  POL --> OPA
  OPA --> DEC{Decision}
  DEC -->|PASS| OK[exit 0]
  DEC -->|FAIL| NO[exit 1]
  DEC -->|ERROR / NOT_ASSESSED| ERR[exit 2]
  DEC --> SUM[security-summary.json + .md<br/>CI artifact + step summary]

  COS[Cosign keyless sign<br/>GitHub OIDC or GitLab OIDC] -.-> IMG
  COS -->|verify against every policy signer| NORM
```

**Decision precedence:** `ERROR` > `NOT_ASSESSED` > `FAIL` > `PASS` > `SKIPPED`
(individual checks that are not required). Exit codes: `0` PASS, `1` FAIL,
`2` ERROR or NOT_ASSESSED. Any scanner crash, missing file, malformed report,
malformed policy or OPA/Cosign outage is `ERROR`, never `PASS`.

## Repository layout

```text
policy/security-gates.yaml            # the one policy file
policies/opa/gate.rego  gate_test.rego # enforcement + OPA unit tests
.gitlab-ci.yml                        # GitLab demo pipeline including the template
ci/gitlab/security.gitlab-ci.yml      # reusable hidden GitLab jobs (same policy/gate)
src/devsecops_gate/
  cli.py            # evaluate, report, check-pins
  policy.py         # policy schema validation
  normalizers/      # gitleaks, semgrep, trivy, sbom parsers
  tools.py          # pinned OPA / Cosign container invocation
  gate.py           # orchestration, exit codes
  report.py         # Markdown + JSON summary
  pins.py           # action SHA / image digest enforcement
scripts/run_scanner.py                 # records scanner exit code and output (GitHub)
scripts/run_scanner.sh                 # POSIX equivalent for GitLab docker CLI jobs
scripts/prove-branches.sh              # local-only proof branch generator (dry-run default)
ci/tools.lock.yaml                     # pinned actions and image digests
.github/workflows/security-reusable.yml  # workflow_call gate
.github/workflows/demo.yml             # build + scan + sign demo app
.github/workflows/ci.yml               # this repo's lint, types, tests, OPA, pins, terraform plan
examples/demo-app/                     # stdlib Python 3.12 JSON service, tests, non-root Dockerfile
examples/terraform/                    # private-bucket baseline, plan only, no cloud credentials
policies/opa/                          # OPA policy and tests
semgrep.yml                            # local Semgrep rules used by CI (no registry fetch)
Dockerfile                             # gate image with baked OPA/Cosign/Syft, non-root
docs/PLAN.md  docs/THREAT_MODEL.md     # plan and threat model
docs/PROOF.md  docs/runbooks/          # real CI evidence and proof runbook
```

`docs/PROOF.md` records the real GitHub Actions run IDs, commits, job
conclusions and gate summaries; the reproduction runbook is
`docs/runbooks/proof-branches.md`.

## The one policy file

`policy/security-gates.yaml` is the only place thresholds, required checks and
exceptions are declared:

```yaml
version: 1
checks:
  secret:    {required: true, fail_on_severity: high}
  sast:      {required: true, fail_on_severity: high}
  sca:       {required: true, fail_on_severity: high}
  iac:       {required: true, fail_on_severity: high}
  container: {required: true, fail_on_severity: critical}
supply_chain:
  sbom_required: true
  signature_required: true
  allowed_signers:
    - issuer: https://token.actions.githubusercontent.com
      identity_regexp: "^https://github\\.com/joeabur/enterprise-devsecops-framework/\\.github/workflows/.+$"
    - issuer: https://gitlab.com
      identity_regexp: "^https://gitlab\\.com/joeabur/enterprise-devsecops-framework//\\.gitlab-ci\\.yml@refs/(heads|tags)/.+$"
exceptions: []
```

Severity levels are `info`, `low`, `medium`, `high`, `critical`. Mapping of
scanner output to those levels:

| Scanner | Mapping |
|---|---|
| Gitleaks | every finding is `high` (Gitleaks has no severity); `Secret`/`Match` are never copied into findings or reports |
| Semgrep | `ERROR` → `high`, `WARNING` → `medium`, `INFO` → `low`; unknown severities and scan `errors` fail closed |
| Trivy (SCA, IaC, container) | Trivy severity lower-cased; `UNKNOWN` (unrated advisories such as `TEMP-*`) is mapped to `high`, never ignored |
| Syft SBOM | must be CycloneDX JSON with `metadata.component.name` and at least one component |

Policy validation fails closed: unknown top-level keys or check names, missing
checks, invalid severities/URLs/regexes/booleans, an empty or malformed
`allowed_signers` list, duplicate YAML keys or duplicate exception ids, missing
exception fields and non-date expiries all make the gate return `ERROR` before
OPA is called. The gate tries every allowed signer; only one verified signature
is required, while a Cosign tool error, identity mismatch or unsigned image is
never a pass.

### Exceptions

Exceptions are explicit, owned and time-boxed:

```yaml
exceptions:
  - id: EXC-2026-001
    check: sca
    rule: CVE-2026-0001
    path_prefix: examples/demo-app/
    owner: security-team
    reason: "upgrade tracked in ticket SEC-123"
    expires: 2027-01-31
```

- `check`, `rule` and `path_prefix` (empty string = any path) must match the
  finding; `owner`, `reason` and `expires` are mandatory.
- `expires` is a date only (`YYYY-MM-DD`), never a timestamp. A matching
  exception is honoured while `expires >= today`, where `today` is the UTC date
  of the gate run.
- Applied exceptions are listed in the report; expired exceptions are listed
  under **Expired (not honoured)** and the finding remains a violation.
- Duplicate ids are rejected when the policy loads.

## Reusing the workflow

Copy `policy/security-gates.yaml`, `policies/opa/`, `ci/tools.lock.yaml`,
`semgrep.yml` and the `devsecops_gate` package (or call this repository's
workflow by `uses: joeabur/enterprise-devsecops-framework/.github/workflows/security-reusable.yml@<sha>`)
and call the reusable workflow from your pipeline:

```yaml
name: security
on: [push, pull_request]
permissions: {}

jobs:
  security:
    permissions:
      contents: read
      packages: write   # only if this workflow pushes/signs an image
      id-token: write   # only for keyless Cosign signing
    uses: ./.github/workflows/security-reusable.yml
    with:
      working-directory: examples/demo-app
      iac-directory: examples
      policy-path: policy/security-gates.yaml
      semgrep-config: semgrep.yml
      image-ref: ghcr.io/owner/repo/demo-app
      image-digest: ${{ needs.build.outputs.image-digest }}
      sign: true
      report-artifact-name: security-summary
```

Inputs: `working-directory` (default `.`), `iac-directory` (defaults to
`working-directory`), `policy-path`, `semgrep-config`, `image-ref`,
`image-digest`, `sign` (boolean), `report-artifact-name`. If no image is passed
the container/SBOM/sign jobs are skipped; with `signature_required: true` the
gate then returns `NOT_ASSESSED` unless you set `signature_required: false`
for repositories without a container image.

Jobs in the reusable workflow: `secret`, `sast`, `sca`, `iac`, `container`,
`sbom-sign`, `gate`, `report`. Top-level `permissions: {}`; scanner jobs have
`contents: read` only; `container` adds `packages: read`; `sbom-sign` is the
only job with `packages: write` and `id-token: write`; `gate` and `report` have
`contents: read` only. All `uses:` are 40-hex commit SHAs and every image is a
`@sha256:` digest from `ci/tools.lock.yaml`.

How the image jobs work:

- `container` logs in to GHCR with the job token, pulls the image by digest,
  exports it with `docker save`, and scans the exported archive with pinned
  Trivy (`trivy image --input`). Trivy's DB source is pinned to
  `ghcr.io/aquasecurity/trivy-db:2` because the default mirror can time out.
- `sbom-sign` pulls/exports the same image, generates a CycloneDX SBOM with
  pinned Syft (`docker-archive:`), then signs keylessly with pinned Cosign
  using GitHub OIDC (`ACTIONS_ID_TOKEN_REQUEST_URL/TOKEN`). The Cosign image
  runs as uid 65532 and does not read a config mounted at `/root/.docker`, so
  signing passes `--registry-username` / `--registry-password` explicitly from
  the masked job token.
- `gate` downloads `scan-*` artifacts, runs the Python gate with pinned OPA and
  Cosign containers, uploads `reports/` and exits `0`/`1`/`2`.
- `report` appends `security-summary.md` to the GitHub step summary.

## Reusing the GitLab templates

`ci/gitlab/security.gitlab-ci.yml` mirrors the GitHub workflow with hidden
jobs `.security:secret`, `.security:sast`, `.security:sca`, `.security:iac`,
`.security:container`, `.security:sbom-sign`, `.security:gate` and
`.security:report`. It uses the same `policy/security-gates.yaml`, OPA Rego,
normalisers, exit codes and `reports/security-summary.{json,md}` report.

```yaml
include:
  - local: ci/gitlab/security.gitlab-ci.yml   # or project: '<group>/<repo>'
stages: [security-scan, security-gate, security-report]

variables:
  SECURITY_WORKDIR: "examples/demo-app"
  SECURITY_IAC_DIRECTORY: "examples"
  SECURITY_POLICY_PATH: "policy/security-gates.yaml"
  SECURITY_SEMGREP_CONFIG: "semgrep.yml"
  SECURITY_IMAGE_REF: ""        # e.g. ghcr.io/owner/repo/demo-app
  SECURITY_IMAGE_DIGEST: ""     # sha256:...
  # Optional registry login for private images (use protected/masked CI vars):
  # SECURITY_REGISTRY: "ghcr.io"
  # SECURITY_REGISTRY_USER: "..."
  # SECURITY_REGISTRY_PASSWORD: "..."

security:secret:
  extends: .security:secret
# ... extend every hidden job used by your project
```

- Every hidden job sets a digest-pinned `image:` (the `docker:27-cli` image
  from `ci/tools.lock.yaml`, with `entrypoint: [""]` so the shell script runs),
  an explicit stage, `rules`, `allow_failure: false`, artifact paths/expiry and
  no `|| true` or `continue-on-error`.
- Scanner jobs run the same pinned Gitleaks, Semgrep, Trivy and Syft containers
  as GitHub, mounted read-only where appropriate, via `scripts/run_scanner.sh`.
  The wrapper records `<name>.exit/.stdout/.stderr` and exits 0 only so the
  evidence is uploaded; the Python gate decides PASS/FAIL/ERROR.
- The gate job builds the repository `Dockerfile` locally and runs
  `devsecops-gate evaluate`. The image embeds the pinned OPA, Cosign and Syft
  binaries and the CLI uses them directly (`DEVSECOPS_GATE_OPA_BIN`,
  `DEVSECOPS_GATE_COSIGN_BIN`), so the gate itself needs no Docker socket.
  `.security:gate` and `.security:report` use `when: always` so missing/failed
  scanner jobs still produce a fail-closed report instead of being skipped.
- Container/SBOM/signing jobs run only when both `SECURITY_IMAGE_REF` and
  `SECURITY_IMAGE_DIGEST` are set. For a private registry set
  `SECURITY_REGISTRY` plus `SECURITY_REGISTRY_USER`/`SECURITY_REGISTRY_PASSWORD`
  (for the GitLab container registry, `registry.gitlab.com` and the
  `CI_REGISTRY_*` credentials).
- **GitLab OIDC signing is wired, but real execution remains
  `NOT_ASSESSED`.** `.security:sbom-sign` requests a GitLab ID token
  (`id_tokens: SIGSTORE_ID_TOKEN: {aud: sigstore}`) and runs the pinned Cosign
  image with `cosign sign --yes` after the SBOM, passing registry credentials
  explicitly when configured. The shared policy trusts both the GitHub Actions
  issuer and `https://gitlab.com`; the GitLab identity regexp currently scopes
  to the GitLab.com project path `joeabur/enterprise-devsecops-framework`
  (`https://gitlab.com/<project>//.gitlab-ci.yml@refs/heads|tags/...`). If the
  project is imported under another path, update
  `supply_chain.allowed_signers` before signing. This path targets GitLab.com
  with the public Sigstore instance; self-managed GitLab would need its own
  Sigstore/identity configuration. GitLab does not allow Sigstore `id_tokens`
  in CI configs included from another project, so include this template
  locally (as the root `.gitlab-ci.yml` does) or copy it into the project. The
  GitLab gate uses the same policy to verify either a GitHub-signed or
  GitLab-signed image; a real GitLab pipeline/signing run has not been observed
  yet.
- **Runner requirement:** a runner with Docker access (shell executor, or
  Docker executor with `/var/run/docker.sock` and the build directory visible
  at the same path to the host daemon). Docker-in-Docker shared SaaS runners
  without a shared build path are not supported.
- The repo's root `.gitlab-ci.yml` demonstrates the include with the demo app
  paths. It has no GitLab image build job, so without image variables the
  container check is missing (`ERROR`) and signature is `NOT_ASSESSED`; the
  gate exits 2 by design until an allowed signed image is supplied.

**What was validated locally vs not:** the template YAML parses, all hidden
jobs and pins are checked by `tests/unit/test_gitlab_templates.py`, every
script block passes `sh -n`, and the gate image it builds passes
`test_gate_image_runs_self_contained_with_baked_binaries` with real baked OPA.
The GitLab pipeline itself has **not run on a real GitLab runner**
(`NOT_ASSESSED`): no runner/project was created and `gitlab-runner` was not
installed.

## Quick start (local)

Prerequisites: Python 3.12, [uv](https://docs.astral.sh/uv/), Docker (the
integration tests and real scanner runs use digest-pinned containers), and
`make` is not required.

```bash
uv sync --frozen
uv run ruff format --check
uv run ruff check
uv run mypy
uv run pytest tests/unit examples/demo-app -m "not integration"  # includes GitLab template checks
uv run pytest tests/integration -m integration     # Docker required
uv run devsecops-gate check-pins
docker run --rm -v "$PWD/policies/opa:/policy:ro" \
  openpolicyagent/opa:1.23.3@sha256:012b67c82077e3cefb3e461a619d76f02edc1ecac8bb6c5eb1488946ecf92b74 \
  test /policy
```

Run the demo app tests and the service:

```bash
uv run pytest examples/demo-app
uv run python examples/demo-app/app.py      # GET /healthz, /api/v1/greeting?name=Ada, POST /api/v1/echo
```

Terraform is plan-only with mock credentials; it never calls AWS or applies:

```bash
docker run --rm -v "$PWD:/src" -w /src/examples/terraform \
  hashicorp/terraform:1.17.3@sha256:6d6999dfef9c3b8c2e2b34bd13cd8c5f856b17565933d505c62add4893891a0f \
  init -input=false -backend=false -no-color
docker run --rm -v "$PWD:/src" -w /src/examples/terraform \
  hashicorp/terraform:1.17.3@sha256:6d6999dfef9c3b8c2e2b34bd13cd8c5f856b17565933d505c62add4893891a0f \
  plan -input=false -refresh=false -lock=false -no-color
```

### Running the scanners and gate locally

Each scanner is wrapped so a crash becomes an `ERROR` finding for the gate.
The exact commands used by the reusable workflow are in
`.github/workflows/security-reusable.yml` and mirrored by
`tests/integration/test_real_opa.py`; the pattern is:

```bash
mkdir -p scan-results
python3 scripts/run_scanner.py --name sast --output-dir scan-results --timeout 900 -- \
  docker run --rm -v "$PWD:/src:ro" -v "$PWD/scan-results:/out" -w /src \
    semgrep/semgrep:1.190.0@sha256:7addb2e70ff1a67e571b3b5ace219c6148b3cb0ba533008a6e1cf5d6ef164402 \
    semgrep scan --config semgrep.yml --json --output /out/sast.json \
      --metrics=off --disable-version-check --error examples/demo-app
# ... repeat with --name secret|sca|iac|container and the matching command
uv run devsecops-gate evaluate --policy policy/security-gates.yaml \
  --results-dir scan-results --output-dir reports
```

`evaluate` exits `0` PASS, `1` FAIL, `2` ERROR/NOT_ASSESSED and writes
`reports/security-summary.json` and `reports/security-summary.md`.
`uv run devsecops-gate report --summary-json reports/security-summary.json`
re-renders the Markdown from the JSON.

> **Note for Colima/macOS users:** bind-mount scanner inputs/outputs from a
> directory under this repository (as the integration test does with a
> repo-local temp dir). Docker's VM may not see paths under
> `/private/var/folders/...`, and scanners would exit 0 without writing a
> report; the gate still fails closed because the report is missing.

## Sample output

Generated by a local run with real pinned OPA and fixture scanner results
(clean baseline; policy path shortened for readability):

```markdown
# DevSecOps security gate summary

**Overall decision: PASS** (exit code 0)

- Generated (UTC): 2026-12-30T06:30:46.208592Z
- Evaluation date (UTC): 2026-12-29
- Policy: `tests/fixtures/policy/valid.yaml` (sha256 `790ee01e...`)
- Image: `ghcr.io/example/repo/demo-app@sha256:aaaa...`

## Checks

| Check | Decision | Reason | Findings | Violations | Applied exceptions | Expired exceptions |
|---|---|---|---|---|---|---|
| container | PASS | ok | 0 | 0 | 0 | 0 |
| iac | PASS | ok | 1 | 0 | 0 | 0 |
| sast | PASS | ok | 0 | 0 | 0 | 0 |
| sca | PASS | ok | 0 | 0 | 0 | 0 |
| secret | PASS | ok | 0 | 0 | 0 | 0 |

## Violations

None.

## Exceptions

None.

## Supply chain

| Item | Decision | Reason | Detail |
|---|---|---|---|
| sbom | PASS | ok | 2 component(s), name=demo-app, sha256=652f26f7... |
| signature | PASS | verified | 1 signature verification payload(s) |
```

On a failing run the `Violations` section lists each rule, severity, path and
line; on an expired exception it appears under **Expired (not honoured)**; on
a scanner crash the job exits 2 and the report shows the `ERROR` decision with
the scanner's exit detail.

## What was verified

| Area | How it was verified in this build |
|---|---|
| Gate logic, policy parsing, normalisers, pins checker, CLI, scanner wrappers, proof-branch generator | 137 unit/demo tests + OPA 22/22 tests (`tests/unit`, `examples/demo-app`) |
| Real OPA decisions, thresholds, exceptions, expired exceptions, supply chain | `tests/integration/test_real_opa.py` using the pinned OPA container |
| Real scanners on the demo app (Gitleaks, Semgrep, Trivy fs/config/image, Syft) + Dockerfile build + real OPA gate | `test_real_scanners_and_real_opa_end_to_end` (Docker required) |
| Self-contained gate image (baked OPA/Cosign/Syft binaries, local OPA eval) | `test_gate_image_runs_self_contained_with_baked_binaries` (Docker required) |
| GitLab templates | YAML/schema/pin checks, `sh -n` on every script, root include wiring, `id_tokens`/Cosign signing wiring (`tests/unit/test_gitlab_templates.py`); **not run on a real GitLab runner** |
| Multi-signer signature policy | `allowed_signers` validation tests, gate tests for GitHub-signed, GitLab-signed, wrong-identity and unsigned images, and real-OPA integration tests; **GitLab-signed verification has not run against a real GitLab-signed image** |
| Terraform | `terraform init`/`plan` with pinned Terraform container and hashicorp/aws 6.75.0, mock credentials: plan 5 to add, no apply, no cloud calls |
| Pin enforcement | `devsecops-gate check-pins` over workflows, Dockerfiles and `ci/tools.lock.yaml` |
| Gate image | root `Dockerfile` built locally; runs as uid 10001 and prints `--help` |
| Real GitHub Actions clean baseline (`main`) | [run 52703243265](https://github.com/joeabur/enterprise-devsecops-framework/actions/runs/52703243265): all jobs success, gate **PASS** (exit 0), `signature` PASS verified, `sbom` PASS |
| Real GitHub Actions proof branches | `proof/fake-secret` → `secret` FAIL; `proof/vulnerable-dependency` → `sca` FAIL (49 findings, 22 high/critical); `proof/public-storage` → `iac` FAIL (5 high); `proof/unsigned-image` → `signature_missing`; all other jobs/report succeeded; details in [`docs/PROOF.md`](docs/PROOF.md) |
| Cosign keyless sign/verify on GHCR | Real keyless signing on `main` and on the clean image checks of the proof branches; gate verification PASS with 1 payload. First run exposed a Cosign-container config-read failure, fixed in `69a6322` and re-run successfully |
| Main branch ruleset | `protect-main` (ID `30873787`, [`docs/runbooks/main-ruleset.json`](docs/runbooks/main-ruleset.json)): PR required with strict up-to-date `security / gate`, `quality`, `pins`, `opa`, `integration` and `terraform-plan` checks, no bypass actors, deletion/force-push blocked; direct pushes to `main` are rejected |
| Terraform config scan on proof branch | `proof/public-storage` run 52704935769: Trivy config HIGH violations AWS-0086/0087/0091/0092/0093; no apply, no cloud credentials |
| GitLab runner pipeline | **NOT_ASSESSED** — templates and gate image validated locally; no GitLab runner/project was provided |
| GitLab OIDC/Fulcio signing | **Wired, real run NOT_ASSESSED** — `id_tokens` + pinned Cosign signing and policy trust for `https://gitlab.com` are implemented and locally tested; no GitLab runner/project was available to observe a real signed run |

## Limitations and security notes

- The gate enforces that scanners ran and produced well-formed output against
  one policy; it does not prove a scanner's rules are complete.
- GitLab OIDC signing is wired but not exercised on a real GitLab runner; see
  the GitLab section. GitLab runner compatibility (Docker access, shared build
  path) is documented but untested on a real runner.
- The Cosign policy allows any workflow under the repository by regexp and any
  branch/tag pipeline in the expected GitLab project by regexp; narrow
  `allowed_signers[].identity_regexp` to specific workflow files or refs for
  production.
- `gate` intentionally downloads scanner artifacts with
  `continue-on-error: true` only so missing artifacts are reported as
  `ERROR` (status missing) instead of the gate being skipped. No scanner or
  gate step uses `continue-on-error`.
- The demo workflow builds and pushes an image for every branch push, which
  proof branches need. Fork pull requests do not receive `packages: write`
  and their build/push fails rather than being silently skipped.
- Trivy's vulnerability DB is rolling and not digest-pinned; the DB source is
  pinned to `ghcr.io/aquasecurity/trivy-db:2`. A compromised DB feed remains a
  residual risk (see `docs/THREAT_MODEL.md`).
- The integration test uses a persistent gitignored `.cache/trivy` database
  cache so local reruns do not re-download ~150 MB on every run; CI jobs start
  with a fresh cache.
- Proof branches use only a synthetic private-key pattern and a real CVE
  detected by the pinned Trivy DB on a branch-local dependency; no real
  credentials, accounts or employer data are used. See
  [`docs/PROOF.md`](docs/PROOF.md) for actual CI results and remaining
  `NOT_ASSESSED` items (real GitLab runner execution and real GitLab signing).
  A repository owner
  can still change the ruleset itself; the gate cannot protect itself from an
  owner who edits policy and branch protection together.

See `docs/THREAT_MODEL.md` for assets, trust boundaries, threats and residual
risks, and `docs/PLAN.md` for the milestone plan. Report security issues per
`SECURITY.md`.
