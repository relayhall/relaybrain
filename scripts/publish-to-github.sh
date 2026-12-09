#!/usr/bin/env bash
# Build and optionally promote an allowlisted RelayBrain snapshot to canonical GitHub.
set -euo pipefail
umask 077

cleanup_temp_dir() {
  local path=$1 attempt
  for attempt in 1 2 3; do
    if rm -rf -- "$path"; then
      return 0
    fi
    sleep 0.1
  done
  echo "Failed to remove temporary publication directory: $path" >&2
  return 1
}

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(git -C "$SCRIPT_DIR" rev-parse --show-toplevel)
POLICY_PATH='.relaybrain-public-allowlist'
GITLEAKS_IMAGE='ghcr.io/gitleaks/gitleaks@sha256:cdbb7c955abce02001a9f6c9f602fb195b7fadc1e812065883f695d1eeaba854'
GITLEAKS_ARCHIVE='https://github.com/gitleaks/gitleaks/releases/download/v8.28.0/gitleaks_8.28.0_linux_x64.tar.gz'
GITLEAKS_ARCHIVE_SHA256='a65b5253807a68ac0cafa4414031fd740aeb55f54fb7e55f386acb52e6a840eb'
CANONICAL_TARGET='https://github.com/relayhall/relaybrain.git'
BOT_NAME='RelayHall Release Bot'
BOT_EMAIL='release-bot@users.noreply.github.com'
MODE=dry-run
SOURCE_REF=main
TARGET=$CANONICAL_TARGET
RECEIPT=${RELAYBRAIN_PUBLISH_RECEIPT:-/tmp/relaybrain-publish-receipt.json}
TARBALL_PATH=
BUNDLE_PATH=
RELEASE_TAG=
TEST_SCAN=

usage() {
  cat <<'EOF'
Usage: scripts/publish-to-github.sh [options]

Default mode is dry-run: build the exact allowlisted public commit, run N8 residue
and gitleaks checks, show the tree diff, and write a mode-0600 JSON receipt.
Nothing is pushed.

Options:
  --source REF          committed Gitea source (default: main)
  --target URL          dry-run target (production push is canonical GitHub only)
  --receipt PATH        dry-run receipt path
  --tarball PATH        optional deterministic .tar.gz output path
  --bundle PATH         optional deterministic .bundle output path
  --release-tag TAG     optional vMAJOR.MINOR.PATCH tag on the public commit
  --push                owner-approved canonical GitHub push
  --test-push           local file/bare-repository push; requires RELAYBRAIN_TEST_MODE=1
  --test-scan DIR       run only the pinned gitleaks scanner against DIR
  -h, --help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --source) SOURCE_REF=${2:?missing source}; shift 2 ;;
    --target) TARGET=${2:?missing target}; shift 2 ;;
    --receipt) RECEIPT=${2:?missing receipt path}; shift 2 ;;
    --tarball) TARBALL_PATH=${2:?missing tarball path}; shift 2 ;;
    --bundle) BUNDLE_PATH=${2:?missing bundle path}; shift 2 ;;
    --release-tag) RELEASE_TAG=${2:?missing tag}; shift 2 ;;
    --push) MODE=push; shift ;;
    --test-push) MODE=test-push; shift ;;
    --test-scan) TEST_SCAN=${2:?missing scan directory}; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

run_gitleaks() {
  local subcmd=$1
  local source=$2
  if command -v gitleaks >/dev/null 2>&1; then
    [ "$(gitleaks version)" = '8.28.0' ] || {
      echo 'Local gitleaks must be exactly version 8.28.0' >&2
      return 2
    }
    (cd "$source" && gitleaks "$subcmd" --no-banner --no-color --redact=100 --exit-code 1 --max-archive-depth 20 --max-decode-depth 20 .)
  elif command -v docker >/dev/null 2>&1; then
    local dcfg rc
    dcfg=$(mktemp -d)
    printf '{"auths":{}}\n' > "$dcfg/config.json"
    if DOCKER_CONFIG="$dcfg" docker run --rm --network none --workdir /scan -v "$source:/scan:ro" "$GITLEAKS_IMAGE" \
      "$subcmd" --no-banner --no-color --redact=100 --exit-code 1 --max-archive-depth 20 --max-decode-depth 20 .; then
      rc=0
    else
      rc=$?
    fi
    rm -rf "$dcfg"
    return "$rc"
  elif command -v curl >/dev/null 2>&1; then
    local tools archive rc
    tools=$(mktemp -d)
    archive="$tools/gitleaks.tar.gz"
    if ! curl --fail --silent --show-error --location --retry 3 \
      --output "$archive" "$GITLEAKS_ARCHIVE"; then
      rm -rf "$tools"
      return 2
    fi
    if ! printf '%s  %s\n' "$GITLEAKS_ARCHIVE_SHA256" "$archive" | sha256sum --check --status; then
      echo 'Pinned gitleaks archive checksum mismatch' >&2
      rm -rf "$tools"
      return 2
    fi
    tar -xzf "$archive" -C "$tools" gitleaks
    if (cd "$source" && "$tools/gitleaks" "$subcmd" --no-banner --no-color --redact=100 --exit-code 1 --max-archive-depth 20 --max-decode-depth 20 .); then
      rc=0
    else
      rc=$?
    fi
    rm -rf "$tools"
    return "$rc"
  else
    echo "gitleaks is unavailable (install it, Docker, or curl)" >&2
    return 2
  fi
}

scan_tree() {
  local source=$1 expanded rc
  expanded=$(mktemp -d)
  if python3 "$ROOT/scripts/prepare-secret-scan-inputs.py" "$source" "$expanded"; then
    :
  else
    rc=$?
    rm -rf "$expanded"
    return "$rc"
  fi
  if run_gitleaks dir "$source"; then
    :
  else
    rc=$?
    rm -rf "$expanded"
    return "$rc"
  fi
  if [ -n "$(find "$expanded" -type f -print -quit)" ]; then
    if run_gitleaks dir "$expanded"; then
      :
    else
      rc=$?
      rm -rf "$expanded"
      return "$rc"
    fi
  fi
  rm -rf "$expanded"
}

if [ -n "$TEST_SCAN" ]; then
  [ "$MODE" = dry-run ] || { echo "--test-scan cannot be combined with push modes" >&2; exit 2; }
  [ -d "$TEST_SCAN" ] || { echo "Scan directory not found: $TEST_SCAN" >&2; exit 2; }
  scan_tree "$(cd "$TEST_SCAN" && pwd)"
  exit 0
fi

[ -z "$(git -C "$ROOT" status --porcelain)" ] || { echo "Working tree must be clean" >&2; exit 2; }
SOURCE_SHA=$(git -C "$ROOT" rev-parse --verify "$SOURCE_REF^{commit}")
SOURCE_DATE=$(git -C "$ROOT" show -s --format=%cI "$SOURCE_SHA")
SOURCE_DATE_EPOCH=$(git -C "$ROOT" show -s --format=%ct "$SOURCE_SHA")

if [ -n "$RELEASE_TAG" ] && ! [[ "$RELEASE_TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
  echo "Release tag must be vMAJOR.MINOR.PATCH (optional suffix allowed)" >&2
  exit 2
fi

if [ "$MODE" = push ]; then
  [ "$TARGET" = "$CANONICAL_TARGET" ] || { echo "Production push target is fixed to $CANONICAL_TARGET" >&2; exit 2; }
  [ -n "${RELAYBRAIN_PRIVATE_ORIGIN:-}" ] || { echo "RELAYBRAIN_PRIVATE_ORIGIN is required" >&2; exit 2; }
  [ "$(git -C "$ROOT" remote get-url origin)" = "$RELAYBRAIN_PRIVATE_ORIGIN" ] || { echo "Unexpected private working origin" >&2; exit 2; }
  [ "$(git -C "$ROOT" rev-parse HEAD)" = "$SOURCE_SHA" ] || { echo "Production publication must run from the approved source checkout" >&2; exit 2; }
  [ "$(git -C "$ROOT" branch --show-current)" = main ] || { echo "Production publication must run on local main" >&2; exit 2; }
  [ "$SOURCE_SHA" = "$(git -C "$ROOT" rev-parse refs/heads/main)" ] || { echo "Production publication must use local main" >&2; exit 2; }
  [ "$SOURCE_SHA" = "$(git -C "$ROOT" rev-parse refs/remotes/origin/main)" ] || { echo "Production publication must match private origin/main" >&2; exit 2; }
  [ "${RELAYBRAIN_PUBLICATION_APPROVED_SHA:-}" = "$SOURCE_SHA" ] || { echo "Exact owner-approved source SHA is missing or mismatched" >&2; exit 2; }
  [ -n "${RELAYBRAIN_PUBLICATION_APPROVED_PUBLIC_COMMIT:-}" ] || { echo "Owner-approved public commit is required" >&2; exit 2; }
  [ -n "${RELAYBRAIN_PUBLICATION_APPROVED_RECEIPT_SHA256:-}" ] || { echo "Owner-approved receipt SHA-256 is required" >&2; exit 2; }
  [ -n "${GITHUB_TOKEN:-}" ] || { echo "GITHUB_TOKEN is required for owner-approved push" >&2; exit 2; }
elif [ "$MODE" = test-push ]; then
  [ "${RELAYBRAIN_TEST_MODE:-}" = 1 ] || { echo "--test-push is disabled outside RELAYBRAIN_TEST_MODE=1" >&2; exit 2; }
  case "$TARGET" in /*|file://*) ;; *) echo "Test push target must be a local path or file:// URL" >&2; exit 2 ;; esac
fi

TMP=$(mktemp -d)
trap 'cleanup_temp_dir "$TMP"' EXIT
SAFE_GIT_HOME="$TMP/git-home"
mkdir -p "$SAFE_GIT_HOME"
safe_git_remote() {
  (
    cd "$SAFE_GIT_HOME"
    env -i PATH="$PATH" HOME="$SAFE_GIT_HOME" LANG=C LC_ALL=C \
      GIT_CONFIG_NOSYSTEM=1 \
      GIT_TERMINAL_PROMPT="${GIT_TERMINAL_PROMPT:-0}" \
      GIT_ASKPASS="${GIT_ASKPASS:-}" \
      RELAYBRAIN_GITHUB_TOKEN_FILE="${RELAYBRAIN_GITHUB_TOKEN_FILE:-}" \
      git "$@"
  )
}
if [ "$MODE" = push ]; then
  TOKEN_FILE="$TMP/github-token"
  printf '%s' "$GITHUB_TOKEN" > "$TOKEN_FILE"
  chmod 600 "$TOKEN_FILE"
  unset GITHUB_TOKEN
  export RELAYBRAIN_GITHUB_TOKEN_FILE="$TOKEN_FILE"
fi

ACTUAL="$TMP/actual-paths"
POLICY="$TMP/public-allowlist"
git -C "$ROOT" show "$SOURCE_SHA:$POLICY_PATH" > "$POLICY" || {
  echo "Publish allowlist missing from source commit: $POLICY_PATH" >&2
  exit 2
}
git -C "$ROOT" ls-tree -r --name-only "$SOURCE_SHA" > "$ACTUAL"

# Verify allowlist parity: every tree file must be either allowlisted or an explicitly excluded private file,
# allowlist must contain zero excluded private files, and every allowlisted path must exist in SOURCE_SHA.
python3 - "$POLICY" "$ACTUAL" <<'PY'
import sys
from pathlib import Path

policy = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
actual = Path(sys.argv[2]).read_text(encoding="utf-8").splitlines()
private_excluded = {"AGENTS.md", ".gitea/workflows/ci.yml"}

if not policy:
    raise SystemExit("Allowlist is empty")
if any(not p or p != p.strip() for p in policy):
    raise SystemExit("Allowlist contains blank or untrimmed lines")
if len(policy) != len(set(policy)):
    raise SystemExit("Allowlist contains duplicate entries")

policy_set = set(policy)
actual_set = set(actual)

forbidden = sorted(p for p in policy if p in private_excluded or p.startswith(".gitea/") or p.startswith(".git/"))
if forbidden:
    raise SystemExit(f"Allowlist contains forbidden private path(s): {forbidden}")

missing_from_tree = sorted(policy_set - actual_set)
if missing_from_tree:
    raise SystemExit(f"Allowlisted path(s) missing from source tree: {missing_from_tree}")

unclassified = sorted((actual_set - policy_set) - private_excluded)
if unclassified:
    raise SystemExit(f"Unclassified path(s) in source tree (add to allowlist or private exclusions): {unclassified}")

expected_allowlist = [p for p in actual if p not in private_excluded]
if policy != expected_allowlist:
    raise SystemExit("Allowlist order does not match git ls-tree -r --name-only order")
PY

SNAPSHOT="$TMP/snapshot"
mkdir -p "$SNAPSHOT"
mapfile -t ALLOWED < "$POLICY"
git -C "$ROOT" archive --format=tar "$SOURCE_SHA" -- "${ALLOWED[@]}" | tar -xf - -C "$SNAPSHOT"
python3 "$SNAPSHOT/scripts/verify_n8_publication_pack.py" --root "$SNAPSHOT"
scan_tree "$SNAPSHOT"
ALLOWLIST_SHA=$(sha256sum "$POLICY" | cut -d' ' -f1)

PUBLIC="$TMP/public"
REMOTE_MAIN=
REMOTE_REFS=
if REMOTE_REFS=$(safe_git_remote ls-remote "$TARGET" 2>"$TMP/ls-remote.err"); then
  REMOTE_MAIN=$(printf '%s\n' "$REMOTE_REFS" | awk '$2 == "refs/heads/main" { print }')
  if [ -z "$REMOTE_MAIN" ] && [ -n "$REMOTE_REFS" ]; then
    echo "Target repository has refs but no main; refusing to treat it as empty" >&2
    exit 2
  fi
elif [ "$MODE" != dry-run ]; then
  echo "Target repository is not accessible" >&2
  exit 2
else
  echo "Dry-run note: target is absent or inaccessible; modelling the initial root commit." >&2
fi

if [ -n "$REMOTE_MAIN" ]; then
  safe_git_remote clone --quiet --single-branch --branch main "$TARGET" "$PUBLIC"
  BASE_COMMIT=$(git -C "$PUBLIC" rev-parse HEAD)
  git -C "$PUBLIC" rm -r --quiet --ignore-unmatch .
else
  mkdir -p "$PUBLIC"
  git -C "$PUBLIC" init --quiet --initial-branch=main
  BASE_COMMIT=
fi

tar -cf - -C "$SNAPSHOT" . | tar -xf - -C "$PUBLIC"
git -C "$PUBLIC" add -A
git -C "$PUBLIC" config user.name "$BOT_NAME"
git -C "$PUBLIC" config user.email "$BOT_EMAIL"
if git -C "$PUBLIC" diff --cached --quiet; then
  HAS_CHANGES=false
  PUBLIC_COMMIT=$(git -C "$PUBLIC" rev-parse HEAD)
else
  HAS_CHANGES=true
  GIT_AUTHOR_DATE="$SOURCE_DATE" GIT_COMMITTER_DATE="$SOURCE_DATE" \
    git -C "$PUBLIC" commit --quiet --no-gpg-sign -m "RelayBrain public promotion" \
      -m "Source-Gitea-Commit: $SOURCE_SHA"
  PUBLIC_COMMIT=$(git -C "$PUBLIC" rev-parse HEAD)
fi
EXPORTED_TREE=$(git -C "$PUBLIC" rev-parse 'HEAD^{tree}')

# Identity & history invariant check: zero private/lane commits
if git -C "$PUBLIC" log ${BASE_COMMIT:+"$BASE_COMMIT..HEAD"} --format='%an <%ae> | %cn <%ce>' | grep -vxF "$BOT_NAME <$BOT_EMAIL> | $BOT_NAME <$BOT_EMAIL>"; then
  echo "Unexpected author/committer identity in exported public repo" >&2
  exit 2
fi
run_gitleaks git "$PUBLIC"

if [ -n "$REMOTE_MAIN" ] && $HAS_CHANGES; then
  PUSH_REF="refs/heads/promotions/gitea-${SOURCE_SHA:0:12}"
else
  PUSH_REF=refs/heads/main
fi
if [ -n "$RELEASE_TAG" ] && [ -n "$REMOTE_MAIN" ] && $HAS_CHANGES; then
  echo 'Release tags may be created only after a promotion PR has merged to main' >&2
  exit 2
fi

if [ -n "$TARBALL_PATH" ]; then
  mkdir -p "$(dirname "$TARBALL_PATH")"
  git -C "$PUBLIC" archive --format=tar HEAD | gzip -n > "$TARBALL_PATH"
fi
if [ -n "$BUNDLE_PATH" ]; then
  mkdir -p "$(dirname "$BUNDLE_PATH")"
  git -C "$PUBLIC" bundle create --quiet "$BUNDLE_PATH" refs/heads/main
fi

printf 'SOURCE_SHA=%s\nSOURCE_DATE_EPOCH=%s\nPUBLIC_COMMIT=%s\nEXPORTED_TREE=%s\nTARGET=%s\nPUSH_REF=%s\n' \
  "$SOURCE_SHA" "$SOURCE_DATE_EPOCH" "$PUBLIC_COMMIT" "$EXPORTED_TREE" "$TARGET" "$PUSH_REF"
if [ -n "$BASE_COMMIT" ]; then
  git -C "$PUBLIC" diff --stat "$BASE_COMMIT..$PUBLIC_COMMIT"
  git -C "$PUBLIC" diff --name-status "$BASE_COMMIT..$PUBLIC_COMMIT"
else
  git -C "$PUBLIC" show --stat --oneline --summary "$PUBLIC_COMMIT"
fi

write_receipt() {
  SOURCE_SHA="$SOURCE_SHA" SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" PUBLIC_COMMIT="$PUBLIC_COMMIT"   EXPORTED_TREE="$EXPORTED_TREE" TARGET="$TARGET" ALLOWLIST_SHA="$ALLOWLIST_SHA"   PUSH_REF="$PUSH_REF" RELEASE_TAG="$RELEASE_TAG" RECEIPT="$RECEIPT" python3 - <<'PY'
import json, os
from pathlib import Path
path = Path(os.environ['RECEIPT'])
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(json.dumps({
    'schema': 3,
    'sourceSha': os.environ['SOURCE_SHA'],
    'sourceDateEpoch': int(os.environ['SOURCE_DATE_EPOCH']),
    'publicCommit': os.environ['PUBLIC_COMMIT'],
    'exportedTree': os.environ['EXPORTED_TREE'],
    'target': os.environ['TARGET'],
    'pushRef': os.environ['PUSH_REF'],
    'releaseTag': os.environ['RELEASE_TAG'],
    'allowlistSha256': os.environ['ALLOWLIST_SHA'],
}, indent=2) + '\n')
path.chmod(0o600)
PY
}

verify_receipt() {
  python3 - "$RECEIPT" "$SOURCE_SHA" "$SOURCE_DATE_EPOCH" "$PUBLIC_COMMIT" "$EXPORTED_TREE" "$TARGET" "$PUSH_REF" "$RELEASE_TAG" "$ALLOWLIST_SHA" <<'PY'
import json, sys
from pathlib import Path
path = Path(sys.argv[1])
if not path.is_file(): raise SystemExit('dry-run receipt is missing')
data = json.loads(path.read_text())
expected = {
    'schema': 3,
    'sourceSha': sys.argv[2],
    'sourceDateEpoch': int(sys.argv[3]),
    'publicCommit': sys.argv[4],
    'exportedTree': sys.argv[5],
    'target': sys.argv[6],
    'pushRef': sys.argv[7],
    'releaseTag': sys.argv[8],
    'allowlistSha256': sys.argv[9],
}
if data != expected: raise SystemExit('dry-run receipt does not match the exact promotion')
PY
}

if [ "$MODE" = dry-run ]; then
  write_receipt
  printf 'DRY_RUN_ONLY=1\nRECEIPT=%s\n' "$RECEIPT"
  exit 0
fi

verify_receipt
if [ "$MODE" = push ]; then
  [ "$RELAYBRAIN_PUBLICATION_APPROVED_PUBLIC_COMMIT" = "$PUBLIC_COMMIT" ] || { echo "Owner-approved public commit is mismatched" >&2; exit 2; }
  RECEIPT_SHA=$(sha256sum "$RECEIPT" | cut -d' ' -f1)
  [ "$RELAYBRAIN_PUBLICATION_APPROVED_RECEIPT_SHA256" = "$RECEIPT_SHA" ] || { echo "Owner-approved receipt SHA-256 is mismatched" >&2; exit 2; }
fi
if [ -n "$REMOTE_MAIN" ] && ! $HAS_CHANGES && [ -z "$RELEASE_TAG" ]; then
  echo 'The public main tree already matches this source; nothing to promote or tag' >&2
  exit 2
fi
if [ -n "$RELEASE_TAG" ]; then
  git -C "$PUBLIC" tag "$RELEASE_TAG" "$PUBLIC_COMMIT"
fi

if [ "$MODE" = push ]; then
  ASKPASS="$TMP/askpass.sh"
  cat > "$ASKPASS" <<'EOF'
#!/usr/bin/env sh
case "$1" in
  *Username*) printf '%s\n' 'x-access-token' ;;
  *Password*) cat "$RELAYBRAIN_GITHUB_TOKEN_FILE" ;;
  *) exit 1 ;;
esac
EOF
  chmod 700 "$ASKPASS"
  GIT_ASKPASS="$ASKPASS" GIT_TERMINAL_PROMPT=0 safe_git_remote -C "$PUBLIC" push --porcelain "$TARGET" "HEAD:$PUSH_REF"
  if [ -n "$RELEASE_TAG" ]; then
    GIT_ASKPASS="$ASKPASS" GIT_TERMINAL_PROMPT=0 safe_git_remote -C "$PUBLIC" push --porcelain "$TARGET" "refs/tags/$RELEASE_TAG"
  fi
else
  safe_git_remote -C "$PUBLIC" push --porcelain "$TARGET" "HEAD:$PUSH_REF"
  if [ -n "$RELEASE_TAG" ]; then safe_git_remote -C "$PUBLIC" push --porcelain "$TARGET" "refs/tags/$RELEASE_TAG"; fi
fi
printf 'PUSHED_PUBLIC_COMMIT=%s\n' "$PUBLIC_COMMIT"
if [ -n "$REMOTE_MAIN" ] && $HAS_CHANGES; then
  printf 'OPEN_PROMOTION_PR=https://github.com/relayhall/relaybrain/compare/main...promotions/gitea-%s?expand=1\n' "${SOURCE_SHA:0:12}"
fi
