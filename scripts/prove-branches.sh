#!/bin/sh
# Create the four local proof branches, each changing exactly one thing.
# Local only: never pushes, never creates a remote repository, never calls a
# cloud API. Run with --apply to create/recreate the branches from main.
#
# Usage:
#   scripts/prove-branches.sh            # dry run: print what would be created
#   scripts/prove-branches.sh --apply    # create/recreate the four local branches
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
APPLY=0

case "${1:-}" in
  "")
    ;;
  --apply)
    APPLY=1
    ;;
  -h | --help)
    sed -n '2,10p' "$0"
    exit 0
    ;;
  *)
    echo "usage: scripts/prove-branches.sh [--apply]" >&2
    exit 2
    ;;
esac

BRANCHES="proof/fake-secret proof/vulnerable-dependency proof/public-storage proof/unsigned-image"

print_plan() {
  cat <<'EOF'
Proof branches (created locally from main, never pushed by this script):

  proof/fake-secret
    Adds examples/demo-app/proof-secret.pem with a synthetic private-key
    pattern (not a real key) for Gitleaks -> expected gate FAIL, secret.

  proof/vulnerable-dependency
    Adds examples/demo-app/requirements.txt with Django==2.2.0, a real
    package version with critical/high advisories in the pinned Trivy DB
    -> expected gate FAIL, sca.

  proof/public-storage
    Changes examples/terraform/main.tf so the demo S3 bucket is public
    (public-read ACL and all public-access-block flags false; plan only, no
    apply/cloud credentials) -> expected gate FAIL, iac.

  proof/unsigned-image
    Changes .github/workflows/demo.yml from sign: true to sign: false
    -> expected gate FAIL, signature.

After creating the branches, push them explicitly only with approval:
  git push -u origin main
  git push origin proof/fake-secret proof/vulnerable-dependency proof/public-storage proof/unsigned-image

To create/recreate these local branches:
  scripts/prove-branches.sh --apply
EOF
}

if [ "$APPLY" -ne 1 ]; then
  print_plan
  exit 0
fi

if [ -n "$(git -C "$ROOT" status --porcelain)" ]; then
  echo "refusing: working tree is not clean; commit or stash changes first" >&2
  exit 1
fi

if ! git -C "$ROOT" rev-parse --verify --quiet main >/dev/null; then
  echo "refusing: local main branch does not exist" >&2
  exit 1
fi

git -C "$ROOT" switch main >/dev/null

for branch in $BRANCHES; do
  if git -C "$ROOT" show-ref --verify --quiet "refs/heads/$branch"; then
    git -C "$ROOT" branch -D "$branch" >/dev/null
  fi
done

cleanup() {
  git -C "$ROOT" switch main >/dev/null 2>&1 || true
}
trap cleanup EXIT

commit_branch() {
  git -C "$ROOT" add -A
  git -C "$ROOT" commit -q -m "$1"
  git -C "$ROOT" switch main >/dev/null
}

# 1. Synthetic secret fixture.
git -C "$ROOT" switch -c proof/fake-secret main >/dev/null
cat >"$ROOT/examples/demo-app/proof-secret.pem" <<'EOF'
# Synthetic fixture used only to prove the Gitleaks gate. Not a real key.
-----BEGIN PRIVATE KEY-----
MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEAsyntheticproofonlynotarealkey
-----END PRIVATE KEY-----
EOF
commit_branch "proof: add synthetic private-key pattern for secret gate"

# 2. Real vulnerable dependency on this branch only.
git -C "$ROOT" switch -c proof/vulnerable-dependency main >/dev/null
cat >"$ROOT/examples/demo-app/requirements.txt" <<'EOF'
# Proof branch only: pinned old Django has critical/high advisories detected
# by the pinned Trivy vulnerability DB. Not used by the demo app on main.
Django==2.2.0
EOF
commit_branch "proof: pin Django 2.2.0 with known advisories for SCA gate"

# 3. Public S3 bucket (Terraform plan only, no apply).
git -C "$ROOT" switch -c proof/public-storage main >/dev/null
python3 - "$ROOT/examples/terraform/main.tf" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
old_bucket = '''resource "aws_s3_bucket" "artifacts" {
  bucket = "appsec-demo-artifacts-not-real"
}'''
new_bucket = '''resource "aws_s3_bucket" "artifacts" {
  bucket = "appsec-demo-artifacts-not-real"
  acl    = "public-read"
}'''
old_block = '''  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true'''
new_block = '''  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false'''
if text.count(old_bucket) != 1 or text.count(old_block) != 1:
    raise SystemExit("expected baseline S3 bucket and public access block exactly once")
path.write_text(text.replace(old_bucket, new_bucket).replace(old_block, new_block), encoding="utf-8")
PY
commit_branch "proof: make demo S3 bucket public for IaC gate"

# 4. Unsigned image.
git -C "$ROOT" switch -c proof/unsigned-image main >/dev/null
python3 - "$ROOT/.github/workflows/demo.yml" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
old = "      sign: true\n"
new = "      sign: false\n"
if text.count(old) != 1:
    raise SystemExit("expected 'sign: true' exactly once in demo.yml")
path.write_text(text.replace(old, new), encoding="utf-8")
PY
commit_branch "proof: disable image signing for signature gate"

git -C "$ROOT" switch main >/dev/null
trap - EXIT

echo "created local proof branches:"
for branch in $BRANCHES; do
  echo "  $branch $(git -C "$ROOT" rev-parse --short "$branch")"
done
echo
echo "push commands (run only with approval):"
echo "  git push -u origin main"
echo "  git push origin $BRANCHES"
