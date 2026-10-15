#!/bin/sh
# End-to-end check of the registry release / install / update flow on one machine:
#
#   a local registry with a login  stands in for Artifact Registry
#   this machine's Docker          is the build machine (release/bundle/release.sh)
#   Docker-in-Docker containers    are customers' VMs (setup_registry.sh, update.sh)
#
# Small stand-in images replace the 7 GB app and the 26 GB LLM (Dockerfile.standin-*);
# the database is the real ShaktiDB image. The scripts and compose file are this
# checkout's own, uncommitted changes included.
#
#   sh dev_only/qa/registry_e2e/run_e2e.sh          (Git Bash or Linux, Docker running)
#
# Needs: aicyberauditbox-shakthidb:2.1 (or AICB_E2E_DB_IMAGE), python with bcrypt,
# internet (docker:27-dind, registry:2, redis:7-alpine, python:3.12-alpine, curl
# in the VMs), about 3 GB of disk. Everything it creates is removed at the end.
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
PORT="${AICB_E2E_PORT:-5555}"
DB_IMAGE="${AICB_E2E_DB_IMAGE:-aicyberauditbox-shakthidb:2.1}"
REG_B="127.0.0.1:$PORT/aicb"                # the registry, as the build machine names it
REG_C="host.docker.internal:$PORT/aicb"     # the same registry, as the customer VMs name it
REGC="aicb_e2e_registry"
VM1="aicb_e2e_vm1"
VM2="aicb_e2e_vm2"
KEY="aicb-e2e-key-$(date +%s)"
DIR="/opt/aicyberauditbox"
WORK=$(mktemp -d)
PASS=0
FAIL=0
rc=0

# Git Bash: Docker gets Windows paths, and its container paths (/opt, /root) as written.
docker() { MSYS_NO_PATHCONV=1 command docker "$@"; }
winpath() { (cd "$1" && pwd -W 2>/dev/null) || (cd "$1" && pwd); }
log() { printf '\n=== %s\n' "$*"; }
ok()  { PASS=$((PASS + 1)); printf '  PASS  %s\n' "$*"; }
bad() { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$*"; }
# t "what" 'shell test'  -- the test is evaluated here, with the helpers below.
t() { desc="$1"; shift; if eval "$*" >/dev/null 2>&1; then ok "$desc"; else bad "$desc"; fi; }
# A shell command on a customer VM, in the installation folder.
on() { vm="$1"; shift; docker exec -i "$vm" sh -c "cd $DIR 2>/dev/null; $*"; }
tags() { curl -s -u "_json_key:$KEY" "http://127.0.0.1:$PORT/v2/aicb/$1/tags/list"; }
digest() {
    curl -sI -u "_json_key:$KEY" -H "Accept: application/vnd.docker.distribution.manifest.v2+json" \
        -H "Accept: application/vnd.oci.image.manifest.v1+json" -H "Accept: application/vnd.oci.image.index.v1+json" \
        "http://127.0.0.1:$PORT/v2/aicb/$1/manifests/$2" | tr -d '\r' | sed -n 's/^[Dd]ocker-[Cc]ontent-[Dd]igest: //p'
}
cid()  { on "$1" "docker inspect -f '{{.Id}}' $2"; }
img()  { on "$1" "docker inspect -f '{{.Config.Image}}' $2"; }
envv() { on "$1" "sed -n 's/^$2=//p' .env"; }
note() { on "$1" "docker exec shakthidb_service psql -tA -U postgres -p 15234 -d shakthidb_master -c 'select note from e2e'"; }
upd()  { on "$VM1" "$*" > "$WORK/u.log" 2>&1; rc=$?; [ "$rc" -eq 0 ] || sed 's/^/      | /' "$WORK/u.log"; }

cleanup() {
    log "Cleaning up"
    docker rm -f "$VM1" "$VM2" "$REGC" >/dev/null 2>&1
    docker volume rm aicb_e2e_dind1 aicb_e2e_dind2 aicb_e2e_regdata >/dev/null 2>&1
    docker logout "127.0.0.1:$PORT" >/dev/null 2>&1
    for i in $(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E "^127.0.0.1:$PORT/|^aicb-e2e-"); do
        docker rmi -f "$i" >/dev/null 2>&1
    done
    rm -rf "$WORK"
}
trap cleanup EXIT

start_vm() {
    docker rm -f "$1" >/dev/null 2>&1
    docker run -d --privileged --name "$1" -v "$2:/var/lib/docker" docker:27-dind \
        --insecure-registry "host.docker.internal:$PORT" >/dev/null || return 1
    i=0
    until docker exec "$1" docker info >/dev/null 2>&1; do
        i=$((i + 1)); [ "$i" -gt 60 ] && return 1; sleep 2
    done
    # A GCP Ubuntu VM has curl; the docker image does not.
    docker exec "$1" apk add -q curl >/dev/null 2>&1
    docker exec "$1" mkdir -p "$DIR"
    printf '%s' "$KEY" > "$WORK/key.json"
    docker cp "$(winpath "$WORK")/key.json" "$1:/root/key.json" >/dev/null
}

# A throwaway clone of this checkout, with its uncommitted changes committed,
# where release.sh finds the tagged commits it insists on.
commit_tag() { # message tag
    git -C "$WORK/repo" add -A >/dev/null && \
    git -C "$WORK/repo" -c user.name=e2e -c user.email=e2e@example.invalid commit -q --allow-empty -m "$1" && \
    git -C "$WORK/repo" tag "$2"
}
APP_DF="dev_only/qa/registry_e2e/Dockerfile.standin-app"
release() {
    (cd "$WORK/repo" && AICB_REGISTRY="$REG_B" sh release/bundle/release.sh "$@" \
        --app-dockerfile "$APP_DF" --smoke-test dev_only/qa/registry_e2e/smoke_standin.py) > "$WORK/release.log" 2>&1
    rc=$?
}

# ============================================================== registry
log "Registry with a login (user _json_key, the key's text as password)"
mkdir -p "$WORK/auth"
python -c "import bcrypt,sys; print('_json_key:' + bcrypt.hashpw(sys.argv[1].encode(), bcrypt.gensalt()).decode())" "$KEY" > "$WORK/auth/htpasswd" \
    || { echo "python with bcrypt is needed"; exit 1; }
docker rm -f "$REGC" >/dev/null 2>&1
docker run -d --name "$REGC" -p "$PORT:5000" -v "$(winpath "$WORK/auth"):/auth" -v aicb_e2e_regdata:/var/lib/registry \
    -e REGISTRY_AUTH=htpasswd -e REGISTRY_AUTH_HTPASSWD_REALM=e2e -e REGISTRY_AUTH_HTPASSWD_PATH=/auth/htpasswd \
    registry:2 >/dev/null || { echo "registry did not start"; exit 1; }
sleep 3
printf '%s' "$KEY" | docker login -u _json_key --password-stdin "127.0.0.1:$PORT" >/dev/null 2>&1; rc=$?
t "build machine logs in with the writer key" '[ "$rc" -eq 0 ]'
t "the registry refuses a wrong key" '[ "$(curl -s -o /dev/null -w "%{http_code}" -u _json_key:wrong http://127.0.0.1:$PORT/v2/)" = 401 ]'

log "Registry content from before release.sh: app 1.2.4, llm 1.2, shakthidb 1.1"
docker build -q -f "$(winpath "$HERE")/Dockerfile.standin-app" --build-arg STANDIN_LEGACY=1 -t "$REG_B/app:1.2.4" "$(winpath "$REPO")" >/dev/null
docker build -q -f "$(winpath "$HERE")/Dockerfile.standin-llm" --build-arg STANDIN_LLM=1 -t "$REG_B/llm:1.2" "$(winpath "$REPO")" >/dev/null
docker tag "$REG_B/llm:1.2" "$REG_B/llm-embed:1.2"
docker tag "$DB_IMAGE" "$REG_B/shakthidb:1.1"
for i in app:1.2.4 llm:1.2 llm-embed:1.2 shakthidb:1.1; do
    docker push -q "$REG_B/$i" >/dev/null || docker push -q "$REG_B/$i" >/dev/null || bad "push $i"
done
t "old-style release is in the registry" 'tags app | grep -q 1.2.4 && tags shakthidb | grep -q 1.1'

# ============================================================== release 1.3.0
log "Throwaway repository with this checkout's changes"
git clone -q "$REPO" "$WORK/repo" && git -C "$WORK/repo" checkout -q "$(git -C "$REPO" rev-parse HEAD)"
( cd "$REPO" && { git diff --name-only HEAD; git ls-files --others --exclude-standard; } ) | while read -r f; do
    if [ -f "$REPO/$f" ]; then mkdir -p "$WORK/repo/$(dirname "$f")" && cp "$REPO/$f" "$WORK/repo/$f"; else rm -f "$WORK/repo/$f"; fi
done
commit_tag "e2e: this checkout" v1.3.0

log "release.sh 1.3.0 -- the first: names the LLM and database already in the registry"
release 1.3.0 --llm-from 1.2 --db-from 1.1
[ "$rc" -eq 0 ] || sed 's/^/      | /' "$WORK/release.log"
t "release 1.3.0 published" '[ "$rc" -eq 0 ]'
t "app:1.3.0 and app:stable are the same image" '[ -n "$(digest app 1.3.0)" ] && [ "$(digest app 1.3.0)" = "$(digest app stable)" ]'
t "no LLM uploaded (llm has only 1.2)" 'tags llm | grep -q "\"1.2\"" && ! tags llm | grep -q 1.3'
t "no database uploaded (shakthidb has only 1.1)" '! tags shakthidb | grep -q 1.3'
t "release log: LLM and database unchanged" 'grep -q "LLM 1.2: unchanged" "$WORK/release.log" && grep -q "Database 1.1: unchanged" "$WORK/release.log"'
t "release log: smoke test ran" 'grep -q "stand-in smoke test passed" "$WORK/release.log"'

log "release.sh refuses what it must refuse"
release 1.3.0
t "a published number is never replaced" '[ "$rc" -eq 1 ] && grep -q "already published" "$WORK/release.log"'
release 1.3.9
t "an untagged version is refused" '[ "$rc" -eq 1 ] && grep -q "There is no tag v1.3.9" "$WORK/release.log"'
echo "# e2e" >> "$WORK/repo/src/backend/main.py"; git -C "$WORK/repo" tag v1.3.8
release 1.3.8
t "uncommitted changes are refused" '[ "$rc" -eq 1 ] && grep -q "uncommitted changes" "$WORK/release.log"'
git -C "$WORK/repo" checkout -q -- src/backend/main.py; git -C "$WORK/repo" tag -d v1.3.8 >/dev/null

# ============================================================== legacy customer
log "Customer VM 1: installed with the OLD setup_registry.sh, release 1.2.4"
start_vm "$VM1" aicb_e2e_dind1 || { bad "VM1 started"; exit 1; }
OLD="HEAD"
git -C "$REPO" show HEAD:release/customer/setup_registry.sh | grep -q "APP_VERSION=1.2.4" || \
    OLD="$(git -C "$REPO" log -1 --format=%H -S'APP_VERSION=1.2.4' -- release/customer/setup_registry.sh)^"
mkdir -p "$WORK/legacy"
git -C "$REPO" show "$OLD:release/customer/setup_registry.sh" > "$WORK/legacy/setup_registry.sh"
git -C "$REPO" show "$OLD:release/customer/docker-compose.registry.yml" > "$WORK/legacy/docker-compose.registry.yml"
docker cp "$(winpath "$WORK/legacy")/." "$VM1:$DIR" >/dev/null
on "$VM1" "docker login -u _json_key --password-stdin host.docker.internal:$PORT < /root/key.json >/dev/null 2>&1 && AICB_REGISTRY=$REG_C sh setup_registry.sh" > "$WORK/vm1_install.log" 2>&1
t "old installer brought up 1.2.4" '[ "$(img "$VM1" aicyberauditbox_app)" = "$REG_C/app:1.2.4" ]'
# A real site uses the default registry; this one names the test registry.
on "$VM1" "echo AICB_REGISTRY=$REG_C >> .env"
on "$VM1" "docker exec shakthidb_service psql -q -U postgres -p 15234 -c 'CREATE DATABASE shakthidb_master' && docker exec shakthidb_service psql -q -U postgres -p 15234 -d shakthidb_master -c \"create table e2e(note text); insert into e2e values ('audit row kept')\" && docker exec aicyberauditbox_app sh -c 'echo evidence > /app/data/evidence.txt'" >/dev/null 2>&1
t "test data in place" 'note "$VM1" | grep -q "audit row kept"'
PW_BEFORE=$(envv "$VM1" POSTGRES_PASSWORD)
LLM_ID=$(cid "$VM1" aicyberauditbox_llm); DB_ID=$(cid "$VM1" shakthidb_service); APP_ID=$(cid "$VM1" aicyberauditbox_app)

log "Getting update.sh onto an old site, as the runbook says"
on "$VM1" "docker pull -q $REG_C/app:stable >/dev/null && id=\$(docker create $REG_C/app:stable) && docker cp \$id:/deploy/update.sh . && docker rm \$id >/dev/null"
t "update.sh taken out of app:stable" 'on "$VM1" "test -f update.sh"'

log "update.sh on 1.2.4 without --yes: the old app cannot say whether an audit runs"
ENV_BEFORE=$(on "$VM1" "cat .env")
upd "sh update.sh"
t "stops (exit 1)" '[ "$rc" -eq 1 ]'
t "says to run it with --yes" 'grep -q "sudo sh update.sh --yes" "$WORK/u.log"'
t ".env untouched" '[ "$(on "$VM1" "cat .env")" = "$ENV_BEFORE" ]'

log "update.sh --yes: 1.2.4 -> 1.3.0"
upd "sh update.sh --yes"
t "updated (exit 0)" '[ "$rc" -eq 0 ]'
t "says Updated 1.2.4 -> 1.3.0" 'grep -q "Updated 1.2.4 -> 1.3.0" "$WORK/u.log"'
t "app runs app:1.3.0" '[ "$(img "$VM1" aicyberauditbox_app)" = "$REG_C/app:1.3.0" ]'
t ".env: APP 1.3.0, LLM 1.2, DB 1.1" '[ "$(envv "$VM1" APP_VERSION)" = 1.3.0 ] && [ "$(envv "$VM1" LLM_VERSION)" = 1.2 ] && [ "$(envv "$VM1" DB_VERSION)" = 1.1 ]'
t "database password unchanged" '[ -n "$PW_BEFORE" ] && [ "$(envv "$VM1" POSTGRES_PASSWORD)" = "$PW_BEFORE" ]'
t "AICB_REGISTRY kept" '[ "$(envv "$VM1" AICB_REGISTRY)" = "$REG_C" ]'
t "each version written once, old comment gone" '[ "$(on "$VM1" "grep -c ^APP_VERSION= .env")" = 1 ] && ! on "$VM1" "grep -q \"Versions to run\" .env"'
docker cp "$VM1:$DIR/docker-compose.registry.yml" "$(winpath "$WORK")/compose_now.yml" >/dev/null
t "compose file is the release's" 'cmp -s "$WORK/compose_now.yml" "$REPO/release/customer/docker-compose.registry.yml"'
t "LLM container left running (same container)" '[ "$(cid "$VM1" aicyberauditbox_llm)" = "$LLM_ID" ]'
t "database container left running (same container)" '[ "$(cid "$VM1" shakthidb_service)" = "$DB_ID" ]'
t "app container replaced" '[ "$(cid "$VM1" aicyberauditbox_app)" != "$APP_ID" ]'
t "audit row still in the database" 'note "$VM1" | grep -q "audit row kept"'
t "uploaded evidence still there" 'on "$VM1" "docker exec aicyberauditbox_app test -f /app/data/evidence.txt"'
t "backup has the database" 'on "$VM1" "grep -q \"audit row kept\" backups/before_1.3.0_*/database.sql"'
t "backup has the evidence" 'on "$VM1" "test -f backups/before_1.3.0_*/files/evidence.txt"'
t "backup has the old .env and compose" 'on "$VM1" "grep -q APP_VERSION=1.2.4 backups/before_1.3.0_*/.env && test -f backups/before_1.3.0_*/docker-compose.registry.yml"'
t "backup readable by root only" '[ "$(on "$VM1" "stat -c %a backups/before_1.3.0_*")" = 700 ]'

log "update.sh again: nothing new"
upd "sh update.sh"
t "exit 0, already on 1.3.0" '[ "$rc" -eq 0 ] && grep -q "Already on release 1.3.0" "$WORK/u.log"'

# ============================================================== 1.3.1: app only
log "release.sh 1.3.1 -- app change only, LLM and database carried over from 1.3.0"
commit_tag "e2e: 1.3.1" v1.3.1
release 1.3.1
[ "$rc" -eq 0 ] || sed 's/^/      | /' "$WORK/release.log"
t "release 1.3.1 published, no --llm-from needed" '[ "$rc" -eq 0 ]'
t "stable is 1.3.1" '[ "$(digest app 1.3.1)" = "$(digest app stable)" ]'

log "update.sh while an audit is running"
on "$VM1" "docker exec aicyberauditbox_app sh -c 'echo 1 > /app/data/running_audits'"
ENV_BEFORE=$(on "$VM1" "cat .env")
upd "sh update.sh"
t "refused (exit 1)" '[ "$rc" -eq 1 ]'
t "says 1 audit(s) running" 'grep -q "1 audit(s) running" "$WORK/u.log"'
t ".env untouched" '[ "$(on "$VM1" "cat .env")" = "$ENV_BEFORE" ]'
t "still on 1.3.0" '[ "$(img "$VM1" aicyberauditbox_app)" = "$REG_C/app:1.3.0" ]'
on "$VM1" "docker exec aicyberauditbox_app sh -c 'echo 0 > /app/data/running_audits'"

log "update.sh: 1.3.0 -> 1.3.1"
LLM_ID=$(cid "$VM1" aicyberauditbox_llm); DB_ID=$(cid "$VM1" shakthidb_service)
upd "sh update.sh"
t "Updated 1.3.0 -> 1.3.1" '[ "$rc" -eq 0 ] && grep -q "Updated 1.3.0 -> 1.3.1" "$WORK/u.log"'
t "LLM container untouched" '[ "$(cid "$VM1" aicyberauditbox_llm)" = "$LLM_ID" ]'
t "database container untouched" '[ "$(cid "$VM1" shakthidb_service)" = "$DB_ID" ]'

# ============================================================== 1.4.0: new LLM
log "release.sh 1.4.0 -- the model server's files changed"
echo "# e2e change" >> "$WORK/repo/release/docker/llm-entrypoint.sh"; commit_tag "e2e: llm change" v1.4.0
release 1.4.0
t "refused: LLM build files changed and no --llm" '[ "$rc" -eq 1 ] && grep -q "build files changed since v1.3.1" "$WORK/release.log"'
docker build -q -f "$(winpath "$HERE")/Dockerfile.standin-llm" --build-arg STANDIN_LLM=2 -t aicb-e2e-llm:new "$(winpath "$REPO")" >/dev/null
release 1.4.0 --llm aicb-e2e-llm:new
[ "$rc" -eq 0 ] || sed 's/^/      | /' "$WORK/release.log"
t "release 1.4.0 published with the new LLM" '[ "$rc" -eq 0 ]'
t "llm:1.4.0 and llm-embed:1.4.0 uploaded" 'tags llm | grep -q 1.4.0 && tags llm-embed | grep -q 1.4.0'
t "no database uploaded" '! tags shakthidb | grep -q 1.4'

log "update.sh: 1.3.1 -> 1.4.0 (LLM changes, database does not)"
LLM_ID=$(cid "$VM1" aicyberauditbox_llm); DB_ID=$(cid "$VM1" shakthidb_service)
upd "sh update.sh"
t "Updated 1.3.1 -> 1.4.0" '[ "$rc" -eq 0 ] && grep -q "Updated 1.3.1 -> 1.4.0" "$WORK/u.log"'
t "LLM replaced, runs llm:1.4.0" '[ "$(img "$VM1" aicyberauditbox_llm)" = "$REG_C/llm:1.4.0" ] && [ "$(cid "$VM1" aicyberauditbox_llm)" != "$LLM_ID" ]'
t "embedding server runs llm-embed:1.4.0" '[ "$(img "$VM1" aicyberauditbox_llm_embed)" = "$REG_C/llm-embed:1.4.0" ]'
t "database container untouched" '[ "$(cid "$VM1" shakthidb_service)" = "$DB_ID" ]'

# ============================================================== fresh install
log "Customer VM 2: fresh install with the new setup_registry.sh (newest = 1.4.0)"
start_vm "$VM2" aicb_e2e_dind2 || { bad "VM2 started"; exit 1; }
docker exec "$VM2" docker volume create other_pgdata >/dev/null   # another site's database on this machine
docker cp "$(winpath "$REPO/release/customer")/setup_registry.sh" "$VM2:$DIR/" >/dev/null
on "$VM2" "AICB_REGISTRY=$REG_C sh setup_registry.sh /root/key.json" > "$WORK/vm2_install.log" 2>&1; rc=$?
[ "$rc" -eq 0 ] || sed 's/^/      | /' "$WORK/vm2_install.log"
t "fresh install succeeded, logged in with the key file" '[ "$rc" -eq 0 ] && grep -q "logged in" "$WORK/vm2_install.log"'
t "installed 1.4.0, the newest" '[ "$(img "$VM2" aicyberauditbox_app)" = "$REG_C/app:1.4.0" ]'
t ".env: APP 1.4.0, LLM 1.4.0, DB 1.1" '[ "$(envv "$VM2" APP_VERSION)" = 1.4.0 ] && [ "$(envv "$VM2" LLM_VERSION)" = 1.4.0 ] && [ "$(envv "$VM2" DB_VERSION)" = 1.1 ]'
PW2=$(envv "$VM2" POSTGRES_PASSWORD)
t "a 24-character database password" '[ "${#PW2}" -eq 24 ]'
t ".env readable by root only" '[ "$(on "$VM2" "stat -c %a .env")" = 600 ]'
t "compose file and update.sh came out of the image" 'on "$VM2" "test -f docker-compose.registry.yml && test -f update.sh"'
t "another site's database volume did not stop it" 'grep -q "1.4.0 is running" "$WORK/vm2_install.log"'
ENV_BEFORE=$(on "$VM2" "cat .env")
on "$VM2" "sh setup_registry.sh" > "$WORK/vm2_again.log" 2>&1; rc=$?
t "running it again only checks it is up" '[ "$rc" -eq 0 ] && grep -q "Already installed here (release 1.4.0)" "$WORK/vm2_again.log"'
t ".env unchanged by the second run" '[ "$(on "$VM2" "cat .env")" = "$ENV_BEFORE" ]'
docker rm -f "$VM2" >/dev/null 2>&1; docker volume rm aicb_e2e_dind2 >/dev/null 2>&1

# ============================================================== 1.5.0: broken
log "release.sh 1.5.0 -- an app that does not start"
commit_tag "e2e: 1.5.0" v1.5.0
APP_DF="dev_only/qa/registry_e2e/Dockerfile.standin-app-broken"
release 1.5.0
APP_DF="dev_only/qa/registry_e2e/Dockerfile.standin-app"
t "release 1.5.0 published" '[ "$rc" -eq 0 ]'

log "update.sh: 1.4.0 -> 1.5.0 fails and goes back"
upd "AICB_UPDATE_WAIT_SECONDS=40 sh update.sh"
t "exit 1" '[ "$rc" -eq 1 ]'
t "says Update failed, back on 1.4.0" 'grep -q "Update failed, back on 1.4.0" "$WORK/u.log"'
t "app runs app:1.4.0 again" '[ "$(img "$VM1" aicyberauditbox_app)" = "$REG_C/app:1.4.0" ]'
t "app answers" 'on "$VM1" "curl -fs -o /dev/null http://localhost:8000/"'
t ".env says 1.4.0 again" '[ "$(envv "$VM1" APP_VERSION)" = 1.4.0 ] && [ "$(envv "$VM1" LLM_VERSION)" = 1.4.0 ]'
t "why it failed is saved" 'on "$VM1" "grep -q \"does not start\" backups/before_1.5.0_*/app_failed_start.log"'
t "audit row still there" 'note "$VM1" | grep -q "audit row kept"'

# ============================================================== back by name
log "update.sh 1.3.1: going back to an earlier release by name"
upd "sh update.sh 1.3.1"
t "Updated 1.4.0 -> 1.3.1" '[ "$rc" -eq 0 ] && grep -q "Updated 1.4.0 -> 1.3.1" "$WORK/u.log"'
t "LLM back on llm:1.2" '[ "$(img "$VM1" aicyberauditbox_llm)" = "$REG_C/llm:1.2" ]'
t "audit row still there" 'note "$VM1" | grep -q "audit row kept"'

printf '\n=== RESULT: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
