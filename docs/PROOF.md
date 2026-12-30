# Proof of real CI behaviour

Repository: <https://github.com/joeabur/enterprise-devsecops-framework> (public).
All evidence below is from real GitHub-hosted Actions runs on 2026-12-30, using
the pinned scanners, GHCR, Cosign keyless signing through GitHub OIDC, and the
shared policy `policy/security-gates.yaml`. Each gate summary is the uploaded
`security-summary` artifact from that run.

## Summary matrix

| Run | Branch and commit | Expected | Actual | Gate summary |
|---|---|---|---|---|
| [52703243265](https://github.com/joeabur/enterprise-devsecops-framework/actions/runs/52703243265) | `main` `69a6322f52d656419060c68b8a7262531b0f6f92` | all checks PASS | all jobs success; gate PASS (exit 0); signature verified | `security-summary.md` |
| [52704936419](https://github.com/joeabur/enterprise-devsecops-framework/actions/runs/52704936419) | `proof/fake-secret` `72968285e5a8edb93fd8e5040affb7e93accb086` | gate FAIL, `secret` | gate failure (exit 1); `secret` FAIL, 1 `private-key` violation | `security-summary.md` |
| [52704937062](https://github.com/joeabur/enterprise-devsecops-framework/actions/runs/52704937062) | `proof/vulnerable-dependency` `6313d033b58176344df35967c27f1c9d25dc8d2e` | gate FAIL, `sca` | gate failure (exit 1); `sca` FAIL, 49 findings / 22 high+critical violations | `security-summary.md` |
| [52704935769](https://github.com/joeabur/enterprise-devsecops-framework/actions/runs/52704935769) | `proof/public-storage` `b6512e1b455676a785ac8030f954ad74e2df206a` | gate FAIL, `iac` | gate failure (exit 1); `iac` FAIL, 5 high violations | `security-summary.md` |
| [52704935799](https://github.com/joeabur/enterprise-devsecops-framework/actions/runs/52704935799) | `proof/unsigned-image` `920ebab5d1ac7d4c5f065c1d548cbd35bd168666` | gate FAIL, `signature` | gate failure (exit 1); all scanner checks PASS, `signature` FAIL `signature_missing` | `security-summary.md` |

In every proof run `build`, `security / secret`, `security / sast`,
`security / sca`, `security / iac`, `security / container`,
`security / sbom-sign`, and `security / report` succeeded; only
`security / gate` failed, which is the required fail-closed outcome. The report
job runs with `if: always()` and published the failing summary in each case.

## Clean baseline (`main`)

- Demo run: [52703243265](https://github.com/joeabur/enterprise-devsecops-framework/actions/runs/52703243265),
  all 10 jobs success (build, five scanners, sbom-sign, gate, report).
- Repo quality run: [52703243321](https://github.com/joeabur/enterprise-devsecops-framework/actions/runs/52703243321),
  all jobs success (`quality`, `integration`, `pins`, `terraform-plan`, `opa`).
- Image: `ghcr.io/joeabur/enterprise-devsecops-framework/demo-app@sha256:d1952c2262dd8cc93205c6e0d330d531b0efba7d76fb8dfa72d8c0df747ffd34`.
- Gate: **PASS** (exit 0), generated `2026-12-30T07:29:47Z`.
- `container` PASS (243 findings, 0 violations), `iac` PASS (1 finding,
  0 violations), `sast` PASS (0), `sca` PASS (0), `secret` PASS (0).
- Supply chain: `sbom` PASS (2755 components), `signature` PASS (`verified`,
  1 signature verification payload).

The gate's signature decision is a real Cosign verification against the image
digest, the policy issuer `https://token.actions.githubusercontent.com`, and
the policy identity regexp for workflows in this repository.

## Proof branch details

### `proof/fake-secret`

Change relative to `main`: one added file,
`examples/demo-app/proof-secret.pem`, containing a clearly synthetic
`-----BEGIN PRIVATE KEY-----` pattern (not a real key).

- Gitleaks found one `private-key` finding; the gate reported **FAIL** (exit 1),
  `secret` FAIL, reason `policy_violation`, 1 finding / 1 violation.
- Violation: `private-key` (high) at
  `examples/demo-app/proof-secret.pem:2`.
- All other checks and the supply chain (including the image signature) passed;
  the branch is blocked solely by the injected secret.

### `proof/vulnerable-dependency`

Change relative to `main`: one added file,
`examples/demo-app/requirements.txt`, pinning `Django==2.2.0` on this branch
only (the demo app on `main` does not use it).

- Trivy SCA found 49 vulnerabilities in `requirements.txt`; the gate reported
  **FAIL** (exit 1), `sca` FAIL, reason `policy_violation`, 49 findings /
  22 violations (6 critical, 16 high).
- Critical violations include `CVE-2019-14234`, `CVE-2019-19844`,
  `CVE-2020-7471`, `CVE-2022-28346`, `CVE-2022-28347` and `CVE-2025-64459`.
- All other checks and the image signature passed.

### `proof/public-storage`

Change relative to `main`: `examples/terraform/main.tf` sets the demo S3 bucket
`acl = "public-read"` and all four public-access-block flags to `false`.
Terraform is not applied and no cloud resources/credentials are used.

- Trivy config found 6 misconfigurations; the gate reported **FAIL** (exit 1),
  `iac` FAIL, reason `policy_violation`, 6 findings / 5 violations.
- Violations (all high): `AWS-0086`, `AWS-0087`, `AWS-0091`, `AWS-0092`,
  `AWS-0093` at `terraform/main.tf` lines 53, 54, 55, 30 and 56. The low
  `AWS-0089` logging finding is below the `high` threshold.
- All other checks and the image signature passed.

### `proof/unsigned-image`

Change relative to `main`: `.github/workflows/demo.yml` passes `sign: false`
to the reusable workflow instead of `sign: true`.

- `build` still pushed the image; `sbom-sign` still generated the SBOM but
  skipped the signing step as requested.
- The gate reported **FAIL** (exit 1); all five scanner checks passed, `sbom`
  passed, and supply chain `signature` FAILed with reason `signature_missing`.
- This confirms an unsigned image is not accepted even when every scanner is
  clean.

## Issue found and fixed by real CI

The first real `main` run ([52702611217](https://github.com/joeabur/enterprise-devsecops-framework/actions/runs/52702611217)
on `1ea366a`) failed in `security / sbom-sign`: the pinned Cosign image runs as
uid 65532 and does not read a Docker config mounted at `/root/.docker`, so the
signature upload to GHCR returned `UNAUTHORIZED`. That run's gate correctly
failed with `signature_missing` even though all scanner checks passed.

Fix in commit `69a6322`: pass the job's registry credentials to Cosign
explicitly with `--registry-username` / `--registry-password` (from masked
`GITHUB_TOKEN`), rather than mounting the runner's Docker config. The rerun
above (`52703243265`) then signed and verified successfully and produced
`signature: PASS verified`.

## Not assessed in this proof

- **GitLab runner execution** — the GitLab templates and self-contained gate
  image are validated locally, but no GitLab runner/project was provided; the
  real GitLab pipeline remains `NOT_ASSESSED`.
- **GitLab OIDC/Fulcio signing** — not wired; documented as `NOT_ASSESSED` in
  the README.
- **Branch protection/ruleset requiring the gate** — proposed but not enabled;
  enabling it is a repository-admin change that was not requested.
- **Pull-request event runs** — proof evidence is from branch pushes. Fork PRs
  do not get `packages: write`, so their image build fails rather than being
  silently skipped (documented in README limitations).

The reproduction steps are in [`docs/runbooks/proof-branches.md`](runbooks/proof-branches.md).
