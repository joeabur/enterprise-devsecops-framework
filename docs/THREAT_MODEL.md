# Threat model — enterprise-devsecops-framework

This is a CI supply-chain gate, not a runtime detector or a SIEM. It decides
whether a repository change, IaC change or container image may pass a pipeline.
The threat model covers decisions made inside CI and the artifacts the gate
trusts. It does not cover the security of the demo application at runtime
beyond what the image scan and Dockerfile checks can see.

## Assets

- **Policy integrity** — `policy/security-gates.yaml` is the single source of
  thresholds, required checks, signature trust anchors and exceptions.
- **Gate code and OPA policy** — `src/devsecops_gate/`, `policies/opa/gate.rego`
  and the normalisers decide PASS/FAIL/ERROR/NOT_ASSESSED.
- **Scanner results** — JSON reports, exit codes and SBOM produced by the
  pinned scanner containers.
- **CI identity and tokens** — the default `GITHUB_TOKEN`/job token, GHCR push
  rights, and the GitHub OIDC token used for keyless Cosign signing.
- **Artifacts and provenance** — container images, signatures, SBOMs and the
  summary report that reviewers and deploy gates rely on.
- **Pinned toolchain** — action SHAs, container image digests, locked Python
  dependencies and the `uv.lock` file.

## Trust boundaries

1. **Repository contributor → CI workflow.** Anyone who can open a pull request
   controls source code, the workflow files and the policy file. A pull request
   from a fork does not receive repository secrets, but it can change what the
   gate evaluates. The `protect-main` ruleset requires a PR with the gate and
   CI checks passing before merge; reviewers still need to review CI/policy
   changes in that PR.
2. **CI job → scanner container.** Scanners run as digest-pinned containers
   with the repository mounted read-only and a separate output directory. Their
   stdout/stderr, exit code and JSON are untrusted input until parsed.
3. **CI job → OPA container.** The Python gate sends a normalised JSON payload
   to a pinned OPA container and treats anything other than a well-formed
   decision object as `ERROR`.
4. **CI job → GHCR / Sigstore / GitHub OIDC.** The sign job can push to GHCR
   and exchange an OIDC token for a short-lived signing certificate; only that
   job receives `packages: write` and `id-token: write`.
5. **Gate output → human reviewer or deploy job.** The Markdown/JSON summary
   and the exit code (`0` PASS, `1` FAIL, `2` ERROR/NOT_ASSESSED) are the
   interface. Consumers must treat exit code 2 as not passing.
6. **GitHub Actions runner → third-party actions and images.** Actions execute
   in the job with its token and workspace; scanner images run with the mounted
   workspace and output directory.

## Threats and abuse cases

| # | Threat / abuse case | Mitigation in this repository | Residual risk |
|---|---|---|---|
| T1 | **Secret value leaked through scanner logs or uploaded artifacts** — Gitleaks reports contain the matched secret by default. | Gitleaks runs with `--redact`; the normaliser never copies `Secret` or `Match` fields, only rule, file, line and description; unit tests assert the synthetic secret string never appears in findings or reports. Scanner output artifacts are retained for 7 days, reports for 14. | A real secret that reaches the repository is still exposed to anyone with repo read access and must be rotated. Gitleaks is pattern-based; it does not catch every secret format. |
| T2 | **Compromised or mutable action/image** — a tag such as `@v4` or `:latest` moves to malicious code. | Every `uses:` is pinned to a 40-hex commit SHA, every image to `@sha256:`, all recorded in `ci/tools.lock.yaml`; `check-pins` enforces lock membership in CI and locally; OPA/Cosign/uv defaults are tested against the lock. | A pinned SHA/digest can still be malicious when first chosen; pin updates need review. Digests for Trivy's vulnerability DB are not pinned (DB is rolling by design) — a compromised DB feed could cause false negatives or positives. |
| T3 | **Scanner crash or missing/malformed output treated as PASS** — the classic copy-paste bug where `continue-on-error` or `|| true` hides a broken scanner. | The wrapper records `exit`, `stdout`, `stderr` and exits 0 only so artifacts upload; the gate reads the exit code; non-zero exit (except Gitleaks 1 = leaks), missing files, unparsable JSON, empty SBOM and scan errors all become check status `error` → OPA `ERROR` → exit 2. No `continue-on-error` is set on scanner or gate steps. | A scanner that exits 0 while silently scanning nothing (e.g. wrong path) can still produce an empty report. Target paths come from typed workflow inputs and the demo uses known directories. |
| T4 | **Policy bypass** — lowering thresholds, making a check non-required or weakening signature rules in the same PR. | The single policy file is schema-validated (unknown keys or checks, invalid severities/URLs/regex/dates fail closed as `ERROR` before OPA runs). OPA itself fails closed on malformed policy/supply-chain inputs. Rego unit tests cover thresholds and approval paths. The `protect-main` ruleset requires a PR with strict, passing `security / gate` and repo CI checks before merge, with no bypass actors (`docs/runbooks/main-ruleset.json`); review of `policy/`, `policies/` and `.github/` is still a reviewer responsibility. | A repository owner can change the ruleset itself, and PR reviewers can approve a policy weakening; the gate cannot protect itself from those with admin rights. |
| T5 | **Exception abuse or expiry drift** — blanket exceptions, unowned waivers, expired exceptions silently honoured. | Exceptions require `id`, `check`, `rule`, `path_prefix`, `owner`, `reason`, `expires` (date only, no timestamps). Duplicate ids and missing fields are policy errors. OPA matches exception on check + rule + path prefix, applies only when `expires >= today` (UTC evaluation date from the gate), lists applied exceptions in the report, and reports but never honours expired ones. Tests cover valid, expired, wrong-rule and wrong-path exceptions. | A valid exception temporarily hides a real finding until its expiry; owners must track the fix. Expiry is evaluated against the runner's UTC date, which a compromised runner could influence. The main branch can still add an exception in a PR — that change must be reviewed. |
| T6 | **Unsigned or wrong-identity image accepted for deploy** — an attacker pushes a similar image tag. | Images are referenced by immutable `@sha256` digest. Cosign verification runs in the pinned container with the policy's `allowed_signers`: each entry pins an OIDC issuer and `--certificate-identity-regexp`, and every signer is tried; verified requires one match, wrong identity → `invalid`/`FAIL`, unsigned → `FAIL`, no image when required → `NOT_ASSESSED` (exit 2), and registry/tool outage or malformed Cosign output → `ERROR` (exit 2). Only the signing job has an OIDC token (`id-token: write` on GitHub, `id_tokens` on GitLab) and registry write. | Verification trusts the configured GitHub Actions and GitLab.com OIDC issuers plus Sigstore's transparency log; if one of those providers or the signing pipeline is compromised, signatures remain valid for the compromised identity. Policy allows any workflow under the repository and any branch/tag pipeline in the expected GitLab project by regexp — narrow `allowed_signers[].identity_regexp` to specific workflow files or refs for production. |
| T7 | **Artifact or cache poisoning** — a PR overwrites scanner results or the gate consumes an artifact from an untrusted run. | Each scanner writes only its own `<name>.exit/.json` into a fresh per-job artifact; the gate downloads `scan-*` artifacts from the same workflow run; normalisers reject missing/wrong shapes; the gate never executes code or trusts paths from scanner output beyond reporting strings. The Trivy cache in local integration tests is gitignored and not uploaded. | `actions/download-artifact` with `continue-on-error: true` is used only so missing artifacts can be reported as missing (`ERROR`) rather than silently skipped; a malicious artifact still has to be produced by a job in the same run. Workflows triggered from forks do not receive write tokens. |
| T8 | **Excessive token permissions / script injection** — a compromised step escalates with `write-all`, or PR-controlled input is interpolated into shell scripts. | Workflows set `permissions: {}` at top level and minimal per-job permissions (`contents: read`; container adds `packages: read`; only `sbom-sign` gets `packages: write` + `id-token: write`). PR/repository values reach shell steps via `env:` and are quoted, not `${{ }}` inside `run:`. Checkout uses `persist-credentials: false`. | Third-party actions pinned by SHA still execute with the job token; least privilege limits impact but does not remove trust in the pinned action code. |
| T9 | **Scanner supply-chain execution** — a scanner image or tool reads repository credentials or writes to the workspace. | Repository mounted `:ro` for secret/SAST/SCA/IaC jobs; scanner jobs run without `id-token: write` or `packages: write`; only the container job can read GHCR packages. Scanner containers cannot access the host Docker socket. | Scanners can read the whole repository, including any committed data; they run with the runner's network access and can exfiltrate what they read if the pinned image itself is malicious. |
| T10 | **Stale or empty SBOM accepted** — missing SBOM or one for the wrong image passes the gate. | SBOM must be a CycloneDX JSON with `bomFormat: CycloneDX`, spec version, metadata component name and at least one component; missing/malformed/empty all become ERROR/FAIL in OPA; the report includes component count and SHA-256 of the SBOM file. | SBOM completeness depends on Syft; distroless or scratch images need separate verification. The gate does not yet cross-check that the SBOM digest matches the scanned image digest cryptographically. |

## Out of scope / explicit non-goals

- Runtime protection, WAF/IDS, SIEM correlation, or incident response.
- Auto-remediation, auto-merging dependency bumps, or hosted dashboards.
- Proving that a scanner's detection rules are complete; this gate enforces
  that the configured scanners ran, produced well-formed results, and were
  evaluated against one policy.
- Protecting against a malicious repository administrator/owner who can
  rewrite workflows, policy and the ruleset together.

## Operational notes

- The local Windows/macOS developer machine and CI runners are assumed trusted
  enough to run pinned containers; a compromised runner can tamper with any
  result before it reaches the gate.
- Real GitLab runner execution is not verified in this project. GitLab
  templates (including GitLab OIDC `id_tokens` + Cosign signing and the
  multi-signer policy) are validated locally and marked `NOT_ASSESSED` for
  real-run checks until a runner/project is provided.
- Review pin updates (`ci/tools.lock.yaml`) and policy/exception changes with
  the same care as code; they are the trust anchors of the gate.
