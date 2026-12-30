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

## 5. Branch protection (enabled)

`main` is protected by the repository ruleset `protect-main` (ID `30873787`),
enabled on 2026-12-30 after explicit approval. Its definition is
[`docs/runbooks/main-ruleset.json`](main-ruleset.json).

- **Requires a pull request** before merging into `main` (0 required
  approvals, so the solo owner can merge their own PR once checks pass;
  `dismiss_stale_reviews_on_push` is on and no bypass actors are configured).
- **Required checks:** `security / gate`, `quality`, `pins`, `opa`,
  `integration`, and `terraform-plan`, with strict up-to-date checks required.
- **Blocks** branch deletion and non-fast-forward/force pushes.
- Applies to the default branch (`~DEFAULT_BRANCH`), which is `main`.

Future changes to `main`, including policy or workflow changes, must go
through a pull request whose required checks pass. Direct pushes to `main`
are rejected by GitHub. The ruleset JSON can be inspected or updated by a
repository admin:

```bash
gh api repos/joeabur/enterprise-devsecops-framework/rulesets/30873787
# Updating the ruleset is an admin action; apply only deliberately:
# gh api --method PUT repos/joeabur/enterprise-devsecops-framework/rulesets/30873787 \
#   --input docs/runbooks/main-ruleset.json
```

Changing the ruleset itself is still a repository-admin capability; the gate
cannot protect itself from an owner who edits both policy and protection.

