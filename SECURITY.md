# Security policy

This is a lab and reference project. It contains no production credentials,
real cloud accounts, or employer data. The demo app, Terraform configuration
and proof fixtures are synthetic and must never be pointed at real systems.

## Reporting a vulnerability

Open a private GitHub security advisory on the repository
(`https://github.com/joeabur/enterprise-devsecops-framework/security/advisories/new`)
or contact the maintainer directly. Do not include real secrets, customer data
or live exploit payloads in a public issue. Please include the affected file,
the version/commit, and a minimal reproduction.

Expect an acknowledgement within a few working days. This is a
maintainer-run project without a paid support commitment.

## Scope and safe harbour

In scope: the reusable workflows, GitLab templates, Python gate, OPA policy,
pin checker, scripts and demo fixtures in this repository. Out of scope:
third-party scanners and actions (report those upstream), and any deployment
created from the demo by someone else.

Do not test against accounts, registries or infrastructure you do not own.
Run the scanners only on the repository's own fixtures or on systems you are
authorised to scan.

## Secrets in fixtures

Secret-scanning proof branches use synthetic values that match a detector
pattern but are not valid credentials. Never commit a real token or key to
prove that Gitleaks works. If a real secret is ever committed, rotate it
first, then remove it from history.
