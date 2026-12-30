# Runbook — proof branches on GitHub Actions

This runbook reproduces the four proof branches locally, pushes them only with
explicit approval, and checks the real CI outcomes. Nothing here applies
Terraform, creates cloud resources or uses real credentials.

## Prerequisites

- `git` and an authenticated `gh` CLI for the repository owner.
- A clean `main` checkout with `origin` pointing at
  `https://github.com/joeabur/enterprise-devsecops-framework.git`.
- Docker is not required locally for this runbook; GitHub-hosted runners run
  the pinned containers.

## 1. Create the four local branches (dry run first)

```bash
scripts/prove-branches.sh            # print the plan; changes nothing
scripts/prove-branches.sh --apply    # create/recreate the four branches from main
```

Each branch changes exactly one thing relative to `main`:

| Branch | Change | Expected result |
|---|---|---|
| `proof/fake-secret` | `examples/demo-app/proof-secret.pem` with a synthetic private-key pattern | Gitleaks finds `private-key`; gate `FAIL`, `secret` |
| `proof/vulnerable-dependency` | `examples/demo-app/requirements.txt` pins `Django==2.2.0` | Trivy SCA finds critical/high advisories; gate `FAIL`, `sca` |
| `proof/public-storage` | `examples/terraform/main.tf` sets `acl = "public-read"` and all public-access-block flags to `false` (plan only) | Trivy config finds HIGH AWS-0086/0087/0091/0092/0093; gate `FAIL`, `iac` |
| `proof/unsigned-image` | `.github/workflows/demo.yml` changes `sign: true` to `sign: false` | Cosign reports no signature; gate `FAIL`, `signature` |

The secret fixture is synthetic and not a valid credential. The Terraform
branch changes only static configuration and is never planned or applied by
this runbook.

## 2. Push with approval only

Pushing to a remote triggers real workflows, GHCR pushes and keyless signing.
Ask for explicit approval before running:

```bash
git push -u origin main
git push origin proof/fake-secret proof/vulnerable-dependency proof/public-storage proof/unsigned-image
```

## 3. Observe runs

```bash
gh run list --limit 10
# For each run id:
gh run view <run-id> --json workflowName,headBranch,headSha,status,conclusion,url,jobs
gh run watch <run-id> --interval 10 --exit-status
gh run download <run-id> -n security-summary -D reports/<run-id>
```

Expected for a `proof/*` push: `build` succeeds, scanner jobs run, the
reusable workflow's `gate` job fails (exit 1) for the intended check, and the
`report` job publishes the summary. The full actual results are recorded in
`docs/PROOF.md`.

## 4. Clean up (remote deletion requires approval)

```bash
git branch -D proof/fake-secret proof/vulnerable-dependency proof/public-storage proof/unsigned-image
# Remote deletion is a separate remote action; ask before running:
# git push origin --delete proof/fake-secret proof/vulnerable-dependency proof/public-storage proof/unsigned-image
```

## 5. Branch protection (not enabled by this runbook)

Requiring the gate on `main` is a repository-admin change and is proposed
separately, not assumed. If approved, configure a ruleset/branch protection
requiring the reusable workflow's gate check and review of `policy/`,
`policies/`, `.github/` and `ci/`. Without it, a user with write access can
change the policy and workflows in the same pull request.
