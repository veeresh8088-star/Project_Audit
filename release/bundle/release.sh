#!/bin/sh
# AISecurityAuditOps -- publish a release to Artifact Registry. Run on the build
# machine (Git Bash on Windows, or Linux), from anywhere in the repository:
#
#   sh release/bundle/release.sh 1.3.0 [options]
#
# A release is its app image, app:1.3.0. Its labels name the LLM and database
# versions that go with it: the last release's, unless new ones are given here.
# An unchanged LLM or database is therefore not uploaded again, and a customer's
# update.sh neither downloads nor restarts it. When everything is in place,
# app:stable moves to the new release and customers' update.sh installs it.
#
# Before: the commit is tagged v1.3.0 and nothing is uncommitted; Docker is
# logged in to the registry with a writer key:
#   docker login -u _json_key --password-stdin asia-south1-docker.pkg.dev < writer-key.json
#
# Options
#   --rebase           build the app on the last release's app image
#                      (Dockerfile.app.rebase): one small layer to upload. Only
#                      when src/ or config/ changed -- not requirements.txt, a
#                      system package or the model caches.
#   --llm IMAGE        a new LLM image (local): published as llm and llm-embed 1.3.0
#   --db IMAGE         a new database image (local): published as shakthidb 1.3.0
#   --keep-llm         keep the last release's LLM although its build files
#                      changed since then (likewise --keep-db)
#   --llm-from V       the first release made with this script only: the llm /
#   --db-from V        shakthidb version in the registry that goes with it
#   --no-stable        publish, but do not offer it to customers yet
#   --app-dockerfile F / --smoke-test F   for the test harness
set -u
# Git Bash would turn the container paths below (/app, /deploy) into Windows ones.
export MSYS_NO_PATHCONV=1

DEFAULT_REGISTRY="asia-south1-docker.pkg.dev/dhiware-technologies/aicyberauditbox-cmek"
REGISTRY="${AICB_REGISTRY:-$DEFAULT_REGISTRY}"
VERSION_LABEL="org.opencontainers.image.version"
LLM_LABEL="com.dhiware.aicyberauditbox.llm-version"
DB_LABEL="com.dhiware.aicyberauditbox.db-version"

VERSION=""; REBASE=0; LLM_IMAGE=""; DB_IMAGE=""; KEEP_LLM=0; KEEP_DB=0
LLM_FROM=""; DB_FROM=""; STABLE=1; APP_DOCKERFILE=""; SMOKE=""
while [ $# -gt 0 ]; do
    case "$1" in
        --rebase) REBASE=1 ;;
        --llm) LLM_IMAGE="${2:-}"; shift ;;
        --db) DB_IMAGE="${2:-}"; shift ;;
        --keep-llm) KEEP_LLM=1 ;;
        --keep-db) KEEP_DB=1 ;;
        --llm-from) LLM_FROM="${2:-}"; shift ;;
        --db-from) DB_FROM="${2:-}"; shift ;;
        --no-stable) STABLE=0 ;;
        --app-dockerfile) APP_DOCKERFILE="${2:-}"; shift ;;
        --smoke-test) SMOKE="${2:-}"; shift ;;
        -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
        -*) printf 'Unknown option: %s\n' "$1"; exit 2 ;;
        *) VERSION="$1" ;;
    esac
    shift
done

say()  { printf '  %s\n' "$*"; }
step() { printf '\n%s\n' "$*"; }
die()  { printf '\n  [X] %s\n\n' "$*"; exit 1; }
valid() { case "$1" in ""|"<no value>"|stable|*[!0-9A-Za-z._-]*) return 1 ;; esac; return 0; }

valid "$VERSION" || die "Name the release: sh release/bundle/release.sh 1.3.0"

ROOT=$(cd "$(dirname "$0")/../.." && pwd) || exit 1
cd "$ROOT" || exit 1
SMOKE="${SMOKE:-release/bundle/image_smoke_test.py}"

exists()   { docker manifest inspect --insecure "$1" >/dev/null 2>&1; }
# A folder as Docker names it: on Git Bash /tmp/... is C:/Users/.../Temp/...,
# and docker.exe knows only the second.
native()   { (cd "$1" && pwd -W) 2>/dev/null || printf '%s\n' "$1"; }
label_of() { docker image inspect -f "{{ index .Config.Labels \"$2\" }}" "$1" 2>/dev/null; }

printf '%s\n' "==========================================================================="
printf '%s\n' "  AISecurityAuditOps -- publish release $VERSION to $REGISTRY"
printf '%s\n' "==========================================================================="

# ------------------------------------------------------------------ 1. source
step "[1/6] Checking the source"
git rev-parse --git-dir >/dev/null 2>&1 || die "$ROOT is not a git checkout."
[ -z "$(git status --porcelain --untracked-files=no)" ] \
    || die "There are uncommitted changes. A release is built from a commit: commit them, or stash them."
TAG_COMMIT=$(git rev-parse -q --verify "refs/tags/v$VERSION^{commit}") \
    || die "There is no tag v$VERSION. Tag the commit to release:  git tag v$VERSION"
[ "$TAG_COMMIT" = "$(git rev-parse HEAD)" ] \
    || die "Tag v$VERSION is not the checked-out commit. Check out v$VERSION, or move the tag."
say "v$VERSION = $(git rev-parse --short HEAD), nothing uncommitted"

# ------------------------------------------------------------------ 2. registry
step "[2/6] Checking the registry"
docker info >/dev/null 2>&1 || die "Docker is not running."
exists "$REGISTRY/app:$VERSION" \
    && die "Release $VERSION is already published. A published number is never replaced -- customers on it would silently change. Use the next number."
PREV=""; PREV_LLM=""; PREV_DB=""
if exists "$REGISTRY/app:stable"; then
    docker pull -q "$REGISTRY/app:stable" >/dev/null || die "Could not download $REGISTRY/app:stable."
    PREV=$(label_of "$REGISTRY/app:stable" "$VERSION_LABEL")
    PREV_LLM=$(label_of "$REGISTRY/app:stable" "$LLM_LABEL")
    PREV_DB=$(label_of "$REGISTRY/app:stable" "$DB_LABEL")
    valid "$PREV" || PREV=""
    valid "$PREV_LLM" || PREV_LLM=""
    valid "$PREV_DB" || PREV_DB=""
fi
say "Newest release now: ${PREV:-none made with this script yet}"

if [ -n "$LLM_IMAGE" ]; then
    docker image inspect "$LLM_IMAGE" >/dev/null 2>&1 || die "--llm $LLM_IMAGE: no such image on this machine."
    LLM_V="$VERSION"
else
    LLM_V="${LLM_FROM:-$PREV_LLM}"
    valid "$LLM_V" || die "No LLM version to carry over. For the first release made with this script, name the one in the registry: --llm-from 1.2"
    exists "$REGISTRY/llm:$LLM_V" && exists "$REGISTRY/llm-embed:$LLM_V" \
        || die "$REGISTRY/llm:$LLM_V or llm-embed:$LLM_V is not in the registry."
fi
if [ -n "$DB_IMAGE" ]; then
    docker image inspect "$DB_IMAGE" >/dev/null 2>&1 || die "--db $DB_IMAGE: no such image on this machine."
    DB_V="$VERSION"
else
    DB_V="${DB_FROM:-$PREV_DB}"
    valid "$DB_V" || die "No database version to carry over. For the first release made with this script, name the one in the registry: --db-from 1.1"
    exists "$REGISTRY/shakthidb:$DB_V" || die "$REGISTRY/shakthidb:$DB_V is not in the registry."
fi

# An LLM or database carried over must still match its build files: if they
# changed since the last release, the image has to be rebuilt and named here.
if [ -n "$PREV" ] && git rev-parse -q --verify "refs/tags/v$PREV" >/dev/null; then
    LLM_FILES="release/docker/Dockerfile.llm release/docker/Dockerfile.llm.rebase release/docker/llm-entrypoint.sh"
    DB_FILES="release/docker/Dockerfile.db release/docker/init.sql"
    # shellcheck disable=SC2086
    if [ -z "$LLM_IMAGE" ] && [ "$KEEP_LLM" = 0 ] && ! git diff --quiet "v$PREV" HEAD -- $LLM_FILES; then
        die "The model server's build files changed since v$PREV:
$(git diff --stat "v$PREV" HEAD -- $LLM_FILES)
      Build the LLM image and name it (--llm IMAGE), or keep the old one anyway (--keep-llm)."
    fi
    # shellcheck disable=SC2086
    if [ -z "$DB_IMAGE" ] && [ "$KEEP_DB" = 0 ] && ! git diff --quiet "v$PREV" HEAD -- $DB_FILES; then
        die "The database image's build files changed since v$PREV. Build it and name it (--db IMAGE), or keep the old one anyway (--keep-db)."
    fi
elif [ -n "$PREV" ]; then
    say "No tag v$PREV here, so the LLM and database build files cannot be compared with it."
fi
say "This release: app $VERSION, LLM $LLM_V, database $DB_V"

# ------------------------------------------------------------------ 3. build
APP="$REGISTRY/app:$VERSION"
LABELS="--label $VERSION_LABEL=$VERSION --label $LLM_LABEL=$LLM_V --label $DB_LABEL=$DB_V"
if [ -n "$APP_DOCKERFILE" ]; then
    step "[3/6] Building the app ($APP_DOCKERFILE)"
    # shellcheck disable=SC2086
    docker build -f "$APP_DOCKERFILE" $LABELS -t "$APP" . || die "The build failed. Nothing was uploaded."
elif [ "$REBASE" = 1 ]; then
    [ -n "$PREV" ] || die "--rebase builds on the last release, and there is none yet. Build it in full (without --rebase)."
    step "[3/6] Building the app on release $PREV (Dockerfile.app.rebase)"
    # shellcheck disable=SC2086
    docker build -f release/docker/Dockerfile.app.rebase --build-arg "APP_BASE_IMAGE=$REGISTRY/app:$PREV" \
        $LABELS -t "$APP" . || die "The build failed. Nothing was uploaded."
else
    step "[3/6] Building the app (Dockerfile.app; the first time this takes a while)"
    # shellcheck disable=SC2086
    docker build -f release/docker/Dockerfile.app $LABELS -t "$APP" . || die "The build failed. Nothing was uploaded."
fi

# ------------------------------------------------------------------ 4. check
step "[4/6] Checking the built image"
[ "$(label_of "$APP" "$VERSION_LABEL")" = "$VERSION" ] && [ "$(label_of "$APP" "$LLM_LABEL")" = "$LLM_V" ] \
    && [ "$(label_of "$APP" "$DB_LABEL")" = "$DB_V" ] || die "The image does not carry its versions. Nothing was uploaded."
WORK=$(mktemp -d) || die "Cannot create a working folder."
trap 'rm -rf "$WORK"' EXIT
CID=$(docker create "$APP") || die "Could not open the built image."
docker cp "$CID:/deploy/." "$(native "$WORK")" >/dev/null 2>&1
GOT=$?
docker rm "$CID" >/dev/null 2>&1
[ "$GOT" -eq 0 ] || die "The image has no /deploy folder. Nothing was uploaded."
for f in docker-compose.registry.yml update.sh setup_registry.sh; do
    cmp -s "$WORK/$f" "release/customer/$f" || die "/deploy/$f in the image is not this commit's release/customer/$f. Nothing was uploaded."
done
say "Versions and installation files (/deploy) are right"
[ -f "$SMOKE" ] || die "No smoke test at $SMOKE."
docker run --rm -i --network none --entrypoint python -e POSTGRES_PASSWORD= -w /app "$APP" - < "$SMOKE" \
    || die "The smoke test failed (above). Nothing was uploaded."
say "Smoke test passed"

# ------------------------------------------------------------------ 5. upload
step "[5/6] Uploading"
if [ -n "$LLM_IMAGE" ]; then
    for c in llm llm-embed; do
        docker tag "$LLM_IMAGE" "$REGISTRY/$c:$LLM_V" && docker push -q "$REGISTRY/$c:$LLM_V" >/dev/null \
            || die "Uploading $c failed. Nothing is offered to customers; run this again."
        say "$REGISTRY/$c:$LLM_V  (uploaded from $LLM_IMAGE)"
    done
else
    say "LLM $LLM_V: unchanged, already in the registry -- nothing to upload"
fi
if [ -n "$DB_IMAGE" ]; then
    docker tag "$DB_IMAGE" "$REGISTRY/shakthidb:$DB_V" && docker push -q "$REGISTRY/shakthidb:$DB_V" >/dev/null \
        || die "Uploading shakthidb failed. Nothing is offered to customers; run this again."
    say "$REGISTRY/shakthidb:$DB_V  (uploaded from $DB_IMAGE)"
else
    say "Database $DB_V: unchanged, already in the registry -- nothing to upload"
fi
# The app last: until it is up, nothing names the images above.
docker push -q "$APP" >/dev/null || die "Uploading $APP failed. Nothing is offered to customers; run this again."
say "$APP  (uploaded)"

# ------------------------------------------------------------------ 6. stable
if [ "$STABLE" = 0 ]; then
    step "[6/6] Not offered to customers (--no-stable). A customer can install it by name: sudo sh update.sh $VERSION"
    exit 0
fi
step "[6/6] Offering $VERSION to customers (app:stable)"
# Its layers are on the registry already: this sends only the tag.
docker tag "$APP" "$REGISTRY/app:stable" && docker push -q "$REGISTRY/app:stable" >/dev/null \
    || die "Could not move app:stable. $VERSION is published but not offered; run: docker push $REGISTRY/app:stable"
printf '\n  [ok] Release %s published%s: app %s, LLM %s, database %s.\n' "$VERSION" "${PREV:+ (was $PREV)}" "$VERSION" "$LLM_V" "$DB_V"
say "Customers install it with:  sudo sh update.sh"
