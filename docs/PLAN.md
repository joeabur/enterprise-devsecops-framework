# Plan — enterprise-devsecops-framework

Status: **approved** (2026-12-29). M0–M3 (Prompts B–D) complete: local verification plus real GitHub Actions runs, GHCR pushes and Cosign keyless sign/verify; `main` protected by the `protect-main` ruleset. GitLab OIDC signing is wired and locally validated; real GitLab runner execution/signing remain `NOT_ASSESSED`.
Last updated: 2026-12-31 (GitLab OIDC signing and multi-signer policy wired and validated locally).

### Completed follow-up (approved 2026-12-30): wire GitLab OIDC signing + multi-signer policy

1. Extend `policy/security-gates.yaml` and `src/devsecops_gate/policy.py` from
   one issuer/identity pair to `supply_chain.allowed_signers` (list of
   `{issuer, identity_regexp}`), listing GitHub Actions and GitLab.com
   (`https://gitlab.com`, project `joeabur/enterprise-devsecops-framework`).
   → verify: valid/invalid policy fixtures and unit tests; `opa test` covers
   malformed signer policy.
2. Make `verify_image` try each allowed signer and aggregate outcomes
   fail-closed (verified only if one signer verifies; otherwise a tool error is
   `error`, an identity mismatch is `invalid`, and no signatures is `unsigned`).
   → verify: unit tests for GitHub-signed, GitLab-signed, unsigned, wrong
   identity and tool outage; integration tests with real OPA.
3. Add GitLab `id_tokens: SIGSTORE_ID_TOKEN: {aud: sigstore}` and pinned Cosign
   keyless sign (with explicit registry credentials when provided) to
   `.security:sbom-sign`; update root `.gitlab-ci.yml` comments.
   → verify: GitLab template unit tests, `sh -n`, pin checker.
4. Update README, PROOF, PLAN, THREAT_MODEL and GitLab comments. Real GitLab
   pipeline execution stays **NOT_ASSESSED** (no runner/project available);
   the GitLab signing path is wired and locally validated only.
   → verify: ruff, mypy, unit/demo tests, integration tests, OPA tests,
   `check-pins`, docs diff; then PR through the protected `main` flow.

Local verification (2026-12-31): 143 unit/demo tests and 14 integration tests
pass (including real OPA with a GitLab-signed image), OPA 26/26, `check-pins`,
ruff format/check, mypy and `sh -n` on every GitLab script are clean. No live
GitLab run was possible, so real GitLab execution/signing remains
**NOT_ASSESSED**.

## 1. Problem and goal

Teams copy the same security jobs into every repository, and each copy drifts:
different severity thresholds, mutable action tags, scanner failures that pass
the build, and exceptions with no owner or expiry. This project provides one
reusable, fail-closed DevSecOps gate that can be called from GitHub Actions and
GitLab CI with the same policy file, the same normalised result format and one
summary report.

Scope: secret detection, SAST, SCA, IaC scan, container scan, SBOM, Cosign
signing/verification and OPA policy gates. A small demo app, Terraform fixture
and proof branches exercise the gates. This is CI supply-chain security, not
runtime detection or a SIEM.

## 2. Starting point (keep / fix / drop)

No existing `devsecops-security-pipeline` repository was found in this
workspace, so this is a fresh repository and there is no `reference/` directory
to copy or review.

- **Adopt / keep:** one policy file for all thresholds and exceptions; every
  scanner result normalised before evaluation; fail closed on scanner crashes,
  missing output, malformed policy or unavailable OPA; minimal per-job token
  permissions; every action pinned to a 40-hex commit SHA and every image to a
  `@sha256:` digest; exceptions require owner, reason and expiry date.
- **Fix from common copy-paste pipelines:** scanner jobs that pass on non-zero
  tool crashes; thresholds duplicated across workflows; `write-all` or
  top-level write permissions; `continue-on-error` on security jobs; mutable
  tags (`@v4`, `:latest`); unsigned images accepted by deploy gates;
  exceptions with no expiry.
- **Drop / do not build:** a hosted dashboard/SaaS, a custom scanner engine,
  auto-remediation, secret values in CI logs, or GitLab-runner provisioning.
  GitLab templates are delivered and linted locally, but are explicitly marked
  **not run on a real GitLab runner** unless the operator later provides one.

## 3. Architecture and repository layout

```text
AGENTS.md
README.md  LICENSE  SECURITY.md  Dockerfile  .dockerignore  .gitignore
docs/PLAN.md  docs/THREAT_MODEL.md  docs/PROOF.md  docs/runbooks/
pyproject.toml  uv.lock
policy/security-gates.yaml          # the one policy file
policies/opa/gate.rego  gate_test.rego
src/devsecops_gate/
  cli.py            # subcommands: evaluate, report, check-pins
  models.py         # normalised finding/run/decision types
  policy.py         # schema validation, date/expiry helpers
  normalizers/      # gitleaks, semgrep, trivy (fs/config/image), cosign, sbom
  opa.py            # invokes pinned OPA, parses decisions
  report.py         # Markdown + JSON summary report
  pins.py           # action SHA / image digest enforcement
tests/unit/  tests/fixtures/{gitleaks,semgrep,trivy,cosign,policy,opa,pins}/
examples/demo-app/                  # small Python 3.12 app, tests, lockfile, Dockerfile
examples/terraform/                 # private-bucket baseline, plan only (no apply)
ci/tools.lock.yaml                  # pinned tool images/actions and versions
ci/gitlab/security.gitlab-ci.yml    # reusable GitLab templates + tests
.github/workflows/security-reusable.yml   # workflow_call reusable gate
.github/workflows/demo.yml          # demo app pipeline on push/PR
scripts/prove-branches.sh           # creates the four local proof branches
```

Mermaid architecture diagram in README: repo source / image / Terraform →
pinned scanner jobs (secret, SAST, SCA, IaC, container) → normaliser → OPA
policy evaluation with `security-gates.yaml` → PASS/FAIL gate + SBOM + Cosign
sign/verify → Markdown/JSON summary report and CI status.

## 4. Tool selection

All tools run through version-pinned, digest-pinned container images in CI
(and through the same pinned images locally with Docker), except GitHub
Actions themselves which are pinned to full commit SHAs. Exact image digests,
tool versions and action SHAs are resolved from official registries/docs
during build and recorded in `ci/tools.lock.yaml`; no flag is added unless
checked against the pinned tool's `--help` or official docs.

| Check | Tool | Output consumed | Gate input |
|---|---|---|---|
| Secret detection | Gitleaks | JSON report | Any leak is `high` (Gitleaks does not emit severity) |
| SAST | Semgrep (repo rules config, no registry fetch in CI) | JSON/SARIF | Semgrep severity mapped ERROR/WARNING/INFO → high/medium/low |
| SCA | Trivy filesystem vulnerability scan | JSON | Trivy severity |
| IaC scan | Trivy config scan over Terraform/Dockerfile | JSON | Trivy severity + rule id |
| Container scan | Trivy image scan | JSON | Trivy severity |
| SBOM | Syft | CycloneDX JSON | Must exist, parse, and contain the scanned image/components |
| Signing / verification | Cosign keyless on GitHub Actions OIDC or GitLab CI OIDC; pinned Cosign for verification | Cosign verify JSON / exit status | Signature required; every policy `allowed_signers` issuer + certificate identity is checked |
| Policy gate | OPA (`opa eval`, `opa test`) | JSON decisions | Rego enforces thresholds and unexpired exceptions |

Notes / constraints to verify at build time, not assume:

- GitHub-hosted runners provide Docker and OIDC (`id-token: write`), so the
  demo pushes the image to GHCR, signs keylessly with Cosign and verifies the
  signature. Verification pins the expected OIDC issuer
  (`https://token.actions.githubusercontent.com`) and certificate identity to
  the demo workflow/repository.
- GitLab templates use the same pinned tool images and the shared Python gate.
  Following current GitLab/Cosign docs, `.security:sbom-sign` requests an OIDC
  ID token (`id_tokens: SIGSTORE_ID_TOKEN: {aud: sigstore}`) and signs with the
  pinned Cosign image; the shared policy trusts both GitHub Actions and
  GitLab.com (`https://gitlab.com`, project path scoped). Real GitLab
  runner/signing execution remains **NOT_ASSESSED** until a runner and project
  are provided.
- Local Docker currently exists; `opa`, `cosign`, `syft` and `gitlab-runner`
  are not installed on this machine, so local runs use digest-pinned
  containers. `gitlab-runner` will not be installed without asking.
- The Python gate uses locked dependencies (`uv.lock`), type hints, ruff, mypy
  and pytest. Policy parsing/validation uses YAML + JSON Schema/Pydantic
  (whichever is added to the lockfile at build time; no unlisted deps).

## 5. One policy file

`policy/security-gates.yaml` is the only place thresholds, required checks and
exceptions are declared. Draft shape (keys validated by the build tests):

```yaml
version: 1
checks:
  secret:
    required: true
    fail_on_severity: high
  sast:
    required: true
    fail_on_severity: high
  sca:
    required: true
    fail_on_severity: high
  iac:
    required: true
    fail_on_severity: high
  container:
    required: true
    fail_on_severity: critical
supply_chain:
  sbom_required: true
  signature_required: true
  allowed_signers:
    - issuer: https://token.actions.githubusercontent.com
      identity_regexp: "^https://github\\.com/<owner>/<repo>/\\.github/workflows/.+$"
    - issuer: https://gitlab.com
      identity_regexp: "^https://gitlab\\.com/<group>/<repo>//\\.gitlab-ci\\.yml@refs/(heads|tags)/.+$"
exceptions:
  - id: EXC-2026-001
    check: sca
    rule: CVE-0000-0000          # exact normalised rule id
    path_prefix: ""              # optional; empty means any location
    owner: security-team
    reason: "fixed in next release, upgrade tracked"
    expires: 2027-01-31          # inclusive UTC date; expired = not honoured
```

Rules:

- Severity order: `info < low < medium < high < critical`. A finding fails its
  check when `severity >= fail_on_severity`.
- An exception suppresses only a finding from the named `check` whose
  `rule` matches exactly (and `path_prefix` matches when non-empty) and whose
  `expires` date is on or after the evaluation date (UTC). Expired exceptions
  are never honoured; the report lists them as `expired_exception`.
- Exceptions cannot suppress scanner failures (`ERROR`/`NOT_ASSESSED`), invalid
  policy, missing SBOM or signature verification failure.
- Unknown keys, unknown check names, missing owner/reason/expires, invalid
  dates, duplicate exception ids and malformed thresholds are policy errors →
  gate `ERROR` (fail closed), never `PASS`.
- OPA Rego is the enforcement point for threshold/exception decisions; Python
  validates the policy, normalises tool output, calls OPA and builds the report.
  OPA unit tests cover at-threshold, above-threshold, below-threshold,
  unexpired exception, expired exception, wrong check/rule/path, missing
  scanner status and malformed severity.

## 6. Gate semantics and summary report

For each required check, the gate records a run status:

- `PASS` — scanner ran, output parsed, no unexcepted finding at/above threshold.
- `FAIL` — policy violation(s) found; lists rule, severity, location, check and
  whether an exception matched.
- `ERROR` — scanner crashed, timed out, produced missing/malformed output, or
  the gate/OPA/policy itself failed. Always a non-zero gate exit.
- `NOT_ASSESSED` — the check could not run because a required facility is
  unavailable (e.g. no registry/OIDC for signing). Always a non-zero gate exit.

Exit codes: `0` only when every required check is `PASS` (and SBOM/signature
requirements pass); `1` for policy `FAIL`; `2` for `ERROR`/`NOT_ASSESSED`.
The single summary report (`reports/security-summary.md` and `.json`) contains
per-check status and reason, finding counts by severity, applied and expired
exceptions, SBOM component count/hash, signature verification result, the
policy file hash and UTC timestamp. It is written as a CI artifact and shown in
the GitHub step summary. Scanner output artifacts are retained only as needed
for the gate/report, never uploaded with secrets or credentials.

## 7. GitHub Actions design (Prompt B)

- `.github/workflows/security-reusable.yml`: `on: workflow_call` with typed
  inputs (`working-directory`, `policy-path`, `image-ref`, `image-digest`,
  `sign`, `registry`, `report-artifact-name`). Jobs: `secret`, `sast`, `sca`,
  `iac`, `container`, `sbom-sign`, `gate`, `report`.
- Permissions: default `permissions: {}` or `contents: read` at workflow level;
  only `sbom-sign` gets `packages: write` + `id-token: write` (and
  `attestations: write` only if actually used) to push/sign to GHCR; gate/report
  jobs get `contents: read` only. No `write-all`.
- Every `uses:` step pinned to a 40-hex commit SHA (with version comment), every
  container image pinned to a digest. Checkout and uv setup are the only
  third-party actions; scanner/signing tools run from pinned images.
- `security-reusable.yml` never sets `continue-on-error` on scanner/gate jobs.
  A scanner crash/non-zero error, empty output or unparsable JSON propagates as
  `ERROR` and fails the gate.
- `.github/workflows/demo.yml`: calls the reusable workflow for
  `examples/demo-app`, builds the image, passes its digest, calls signing job,
  and verifies the signature in the gate before reporting success.
- `examples/demo-app`: small Python 3.12 HTTP/JSON service (standard library or
  a tiny pinned dependency set; include an app test), Dockerfile (non-root
  user), `uv.lock` or pinned requirements, and clean baseline manifests.
- Local tests use fixture scanner outputs (passing, vulnerable, crashed,
  malformed, empty) plus a fake OPA runner; real pinned-container tests run in
  the integration/proof step and real GitHub CI.

## 8. GitLab CI design (Prompt C)

- `ci/gitlab/security.gitlab-ci.yml`: hidden job templates
  `.security:secret`, `.security:sast`, `.security:sca`, `.security:iac`,
  `.security:container`, `.security:sbom-sign`, `.security:gate`,
  `.security:report`; each uses a digest-pinned `image:`, explicit `stage`,
  `rules`, `artifacts` paths/expiry and no `allow_failure: true`. A top-level
  `.gitlab-ci.yml` in the repo demonstrates including the template.
- The same `policy/security-gates.yaml`, normalisers, Rego and summary report
  are used. GitLab-only differences (OIDC token variable, registry login
  variables, artifact syntax) are documented in the template and README.
- OPA policies have `opa test` unit tests runnable locally via the pinned OPA
  image and in CI; Python tests cover policy parsing and OPA decision parsing.
- The GitLab template is linted/validated as YAML locally and its tool commands
  are checked against the pinned images. It will be labelled **not yet run on
  a real GitLab runner** unless a runner is provided and a real pipeline is
  observed; no GitLab cloud project is created without approval.

## 9. Proof branches and real CI evidence (Prompt D)

`scripts/prove-branches.sh` (local only; does not push) creates four branches
from clean `main`, each changing one thing, plus prints the exact push commands
for the operator:

| Branch | Change | Expected blocked job/check |
|---|---|---|
| `proof/fake-secret` | Adds a clearly synthetic, locally verified secret fixture in app code/config (never a real credential) | Gitleaks → gate FAIL, secret |
| `proof/vulnerable-dependency` | Pins a package version with a real CVE detected by the pinned Trivy DB (chosen and verified during build; no guessed CVE) | Trivy SCA → gate FAIL, sca |
| `proof/public-storage` | Terraform change makes the S3 bucket public; `terraform plan` only, no apply, no cloud credentials/resources | IaC scan → gate FAIL, iac |
| `proof/unsigned-image` | Demo workflow call sets `sign: false`, so the built image is pushed without a signature | Cosign verification → gate FAIL, signature |

- Push commands are given to the user; pushing branches to a remote and
  enabling required status checks are remote actions that require explicit
  user approval. If no remote/CI run is available, the proof matrix records
  `NOT_ASSESSED` for actual CI results rather than claiming success.
- For each real run, `docs/PROOF.md` records expected vs actual job conclusion,
  run URL/ID, gate summary (check status, rule id, exit code), and the commit
  SHA. A clean `main` run is recorded too, showing all checks PASS.
- Branch protection: after explicit approval, `main` was protected with the
  `protect-main` repository ruleset (ID `30873787`; definition in
  `docs/runbooks/main-ruleset.json`): PR required, strict up-to-date
  `security / gate`, `quality`, `pins`, `opa`, `integration` and
  `terraform-plan` checks, no bypass actors, deletion and non-fast-forward
  blocked. This was a separate remote admin change with its own confirmation.

## 10. Repo requirements checklist

- [x] README: problem, Mermaid architecture diagram, quick start, sample output
      (summary report), mocked vs real testing table, limitations.
      (Complete: reuse, GitLab section, exceptions, local runs, NOT_ASSESSED table and proof evidence.)
- [x] `docs/THREAT_MODEL.md`: assets, trust boundaries, threats/abuse cases
      (leaked secrets in logs, compromised action/image, policy bypass,
      exception abuse/expiry, scanner crash false pass, unsigned image
      deploy, cache/artifact poisoning), mitigations, residual risks.
- [x] Dockerfile (demo/gate image, non-root, pinned base digest), `.dockerignore`.
- [x] CI workflows pinned to SHAs/digests; `.github/workflows/ci.yml` for this
      repo's own unit tests/lint/type checks.
- [x] LICENSE (MIT), SECURITY.md, `.gitignore`.
- [x] `ci/tools.lock.yaml` + pin-check tests (passing digest/SHA fixture,
      failing mutable tag/unpinned action fixture).
- [x] Locked Python deps (`uv.lock`), ruff/mypy/pytest configured.
- [x] Tests: normalisers, policy schema/thresholds/expiry, OPA Rego unit tests,
      gate exit codes/fail-closed semantics, report content, pin checker,
      demo app tests; Terraform plan/scan is a `ci.yml` job + local evidence
      (no pytest fixture for `terraform plan`).
- [x] Docs: how to reuse the workflow from another repo, how to use the GitLab
      templates, how to add/expire exceptions, how to run locally, what was
      tested with mocks vs real GitHub CI/containers, and what was not run on a
      real GitLab runner. (README covers reuse, GitLab templates, exceptions,
      local runs and the NOT_ASSESSED table; proof evidence in `docs/PROOF.md`.)

## 11. Milestones (to be updated after each build prompt)

- [x] **M0 — Plan** (this document; decisions 1–5 approved 2026-12-29).
- [x] **M1 — Pipelines (Prompt B):** Python gate core + policy + normalisers +
      OPA Rego/tests, reusable GitHub workflow + demo app, pin checker, fixtures
      and unit/integration tests; scanner crash fails gate; minimal permissions.
      Evidence (2026-12-30): `ruff format --check`, `ruff check`, `mypy` clean;
      `pytest tests/unit examples/demo-app -m "not integration"` → 120 passed;
      `pytest tests/integration -m integration` → 12 passed (real pinned OPA,
      Gitleaks, Semgrep, Trivy fs/config/image, Syft, demo image build);
      `opa test /policy` → 22/22; `check-pins` clean; Terraform 1.17.3
      `init`/`plan` with hashicorp/aws 6.75.0 → 5 to add, 0 changed, no apply;
      root gate Dockerfile built, runs as uid 10001. Not yet run on
      GitHub-hosted Actions, GHCR or a GitLab runner (Prompt D / NOT_ASSESSED).
- [x] **M2 — GitLab and policy (Prompt C):** equivalent GitLab templates, OPA
      policy tests end-to-end, one summary report; mark GitLab runner execution
      as not run.
      Evidence (2026-12-30): `ci/gitlab/security.gitlab-ci.yml` with hidden
      `.security:secret|sast|sca|iac|container|sbom-sign|gate|report`, root
      `.gitlab-ci.yml` include, POSIX `scripts/run_scanner.sh`; gate image
      embeds pinned OPA/Cosign/Syft and runs via local binaries
      (`--opa-bin`/`--cosign-bin` + env defaults). `ruff format --check`,
      `ruff check`, `mypy` clean; `pytest tests/unit examples/demo-app -m
      "not integration"` → 134 passed (incl. 6 GitLab template tests: YAML,
      pins, `sh -n`, root wiring); `pytest tests/integration -m integration`
      → 13 passed (incl. self-contained gate image PASS with baked OPA);
      `opa test /policy` → 22/22; `check-pins` clean. GitLab pipeline run is
      **NOT_ASSESSED**: no GitLab runner/project was provided; signing on
      GitLab was initially documented as not wired (later wired in the
      approved follow-up below).
- [x] **M3 — Prove it (Prompt D):** proof branches, push commands, real CI
      expected/actual results in `docs/PROOF.md`, README/threat model final,
      full verification evidence and commit/push approval request.
      Evidence (2026-12-30): public repo created under `joeabur` after explicit
      approval; `main` `69a6322` clean run
      [52703243265](https://github.com/joeabur/enterprise-devsecops-framework/actions/runs/52703243265)
      all jobs success, gate PASS (exit 0), SBOM PASS, signature PASS verified;
      `ci` run 52703243321 all jobs success. Four proof branches each change one
      file and fail only at `security / gate` (exit 1), with report jobs still
      succeeding: `proof/fake-secret` run 52704936419 (`secret` FAIL,
      `private-key`); `proof/vulnerable-dependency` run 52704937062 (`sca` FAIL,
      49 findings / 22 high+critical); `proof/public-storage` run 52704935769
      (`iac` FAIL, 5 high AWS misconfigurations); `proof/unsigned-image` run
      52704935799 (`signature_missing`, all scanner checks PASS). Full detail
      and the Cosign container auth fix (commit `69a6322`, found by first run
      52702611217) are in `docs/PROOF.md` and
      `docs/runbooks/proof-branches.md`. Local final suite: 137 unit/demo tests,
      13 integration tests, OPA 22/22, `check-pins`, ruff and mypy clean.
      GitLab real runner/signing remain **NOT_ASSESSED**. After explicit
      approval, `main` is protected by ruleset `protect-main` (ID `30873787`,
      `docs/runbooks/main-ruleset.json`): PR required, strict required checks
      `security / gate`, `quality`, `pins`, `opa`, `integration`,
      `terraform-plan`, no bypass actors, deletion/non-fast-forward blocked;
      direct pushes to `main` are rejected.

## 12. Decisions approved 2026-12-29

1. **Remote repository and CI runs (approved, with a fresh confirmation before
   push):** create a public GitHub repo under `joeabur` and push
   branches/workflows when Prompt D is reached; CI proof branches and GHCR
   keyless signing need that. I will ask explicitly again before any push.
2. **Demo app dependency (approved):** baseline has no third-party runtime
   dependency; the vulnerable-dependency proof branch adds one on that branch
   only.
3. **Terraform plan (approved):** static Trivy config scanning plus a plan-only
   check with a pinned provider downloaded during `terraform init`; no cloud
   credentials and no apply.
4. **GitLab (approved):** no runner installed; deliver templates plus local
   validation and mark real-run checks `NOT_ASSESSED` unless the operator later
   provides a runner/project.
5. **Signing (approved):** baseline uses keyless Cosign on GitHub OIDC with
   GHCR.

## 13. Acceptance criteria

- A single policy file changes severity thresholds and exception expiry with
  unit tests proving expired exceptions do not suppress and malformed policies
  never pass.
- Every scanner failure path (crash, timeout, empty/malformed output, missing
  artifact, gate/OPA failure) produces `ERROR` and a non-zero gate exit; every
  check has passing and failing fixtures and tests.
- GitHub workflow uses `workflow_call`, minimal per-job permissions, SHA-pinned
  actions and digest-pinned images; demo pipeline passes on main and blocks the
  four proof branches in real CI runs (or records `NOT_ASSESSED` where remote
  execution is unavailable).
- GitLab templates mirror the same checks/gate/policy and are documented as not
  run on a real GitLab runner unless one was actually used.
- README, threat model, SECURITY.md, LICENSE, Dockerfile and CI exist; README
  claims match commands/tests actually run.
