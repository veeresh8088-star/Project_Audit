#!/bin/sh
# AISecurityAuditOps -- first install from Artifact Registry.
#
#   sudo sh setup_registry.sh /path/to/key.json            the newest release
#   sudo sh setup_registry.sh /path/to/key.json 1.3.0      that release
#
# Run it in the folder the product will live in (for example
# /opt/aicyberauditbox). It logs Docker in with the read-only JSON key, finds
# the newest release (the app image tagged "stable") unless one is named, and
# reads from that app image's labels which LLM and database versions go with
# it. It copies the release's docker-compose.registry.yml and update.sh out of
# the app image, creates .env with a random database password and the three
# versions, pulls the images, starts the stack and waits until the application
# answers.
#
# Updates are update.sh's job:  sudo sh update.sh
# Run again on a folder that is already installed, this script only makes sure
# the installed release is running; it never changes the version or .env.
#
# Needs: Docker Engine with the compose plugin, curl or wget, and internet
# access to the registry. Nothing is built on this machine.
set -e

COMPOSE="docker-compose.registry.yml"
DEFAULT_REGISTRY="asia-south1-docker.pkg.dev/dhiware-technologies/aicyberauditbox-cmek"
VERSION_LABEL="org.opencontainers.image.version"
LLM_LABEL="com.dhiware.aicyberauditbox.llm-version"
DB_LABEL="com.dhiware.aicyberauditbox.db-version"
KEY="$1"
WANT="$2"

cd "$(dirname "$0")"

say() { printf '%s\n' "$*"; }
fail() { say ""; say "  [X] $*"; exit 1; }

label_of() { docker image inspect -f "{{ index .Config.Labels \"$2\" }}" "$1" 2>/dev/null; }
valid() { case "$1" in ""|"<no value>"|*[!0-9A-Za-z._-]*) return 1 ;; esac; return 0; }

http_ok() {
    if command -v curl >/dev/null 2>&1; then curl -fs -o /dev/null "$1"; else wget -q -O /dev/null "$1"; fi
}

wait_for_app() {
    say "---> Waiting for the application (the AI model takes a few minutes to load)"
    i=0
    until http_ok http://localhost:8000/; do
        i=$((i + 1))
        [ "$i" -gt 120 ] && fail "The application did not answer after 10 minutes. See: docker compose -f $COMPOSE logs app"
        sleep 5
    done
}

say "==========================================================================="
say "  AISecurityAuditOps -- install from Artifact Registry"
say "==========================================================================="

command -v docker >/dev/null 2>&1 || fail "Docker is not installed. Install Docker Engine and the compose plugin first."
docker compose version >/dev/null 2>&1 || fail "The Docker compose plugin is missing (docker-compose-plugin)."
docker info >/dev/null 2>&1 || fail "Docker is not running, or this user may not use it. Run with sudo."
command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || fail "Neither curl nor wget is installed."

# The registry: AICB_REGISTRY in the environment or in .env, else the default.
REGISTRY="${AICB_REGISTRY:-}"
if [ -z "$REGISTRY" ] && [ -f .env ]; then
    REGISTRY=$(sed -n 's/^AICB_REGISTRY=//p' .env | tail -1)
fi
REGISTRY="${REGISTRY:-$DEFAULT_REGISTRY}"
REGISTRY_HOST="${REGISTRY%%/*}"

# 1. Log in with the read-only key. The key file is read, never copied.
if [ -n "$KEY" ]; then
    [ -f "$KEY" ] || fail "Key file not found: $KEY"
    say "---> Logging in to the registry"
    docker login -u _json_key --password-stdin "$REGISTRY_HOST" < "$KEY" >/dev/null \
        || fail "Login refused. Check the key file (it must be the JSON key you were given)."
    say "  [ok] logged in"
fi

# Already installed: start what is there. The version is update.sh's to change.
if [ -f .env ] && [ -f "$COMPOSE" ]; then
    RUNNING=$(sed -n 's/^APP_VERSION=//p' .env | tail -1)
    say "---> Already installed here (release ${RUNNING:-as set in .env}); making sure it is running"
    say "     To update to a newer release:  sudo sh update.sh"
    docker compose -f "$COMPOSE" up -d
    wait_for_app
    say "  [ok] AISecurityAuditOps is running."
    exit 0
fi
[ -f .env ] && fail ".env is here but $COMPOSE is not. Put back the $COMPOSE it was installed with, or ask your supplier."

# 2. The database volume is created with the password written into .env below and
#    only ever opens with it. Compose names the volume after this folder.
PROJECT=$(basename "$(pwd)" | tr 'A-Z' 'a-z' | tr -cd 'a-z0-9_-')
if docker volume ls -q | grep -qx "${PROJECT}_pgdata"; then
    fail ".env is missing but this folder's database volume (${PROJECT}_pgdata) already exists. Restore the .env it was created with -- a new password would lock the application out of it."
fi

# 3. Which release.
if [ -n "$WANT" ]; then
    VERSION="$WANT"
else
    say "---> Finding the newest release"
    docker pull -q "$REGISTRY/app:stable" >/dev/null || fail "Could not download $REGISTRY/app:stable. Check internet access and the login."
    VERSION=$(label_of "$REGISTRY/app:stable" "$VERSION_LABEL" || true)
fi
valid "$VERSION" || fail "Could not tell which release to install (got '$VERSION'). Name it: sudo sh setup_registry.sh $KEY 1.3.0"

# 4. This release's compose file and update script, out of its app image, and
#    the LLM and database versions that go with it, from its labels.
say "---> Downloading the application image of release $VERSION"
docker pull -q "$REGISTRY/app:$VERSION" >/dev/null || fail "Release $VERSION is not in the registry ($REGISTRY/app:$VERSION)."
LLM_V=$(label_of "$REGISTRY/app:$VERSION" "$LLM_LABEL" || true)
DB_V=$(label_of "$REGISTRY/app:$VERSION" "$DB_LABEL" || true)
valid "$LLM_V" && valid "$DB_V" || fail "Release $VERSION does not say which LLM and database versions go with it. It predates this installer; ask your supplier."
say "  [ok] release $VERSION (LLM $LLM_V, database $DB_V)"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
CID=$(docker create "$REGISTRY/app:$VERSION") || fail "Could not open the application image."
docker cp "$CID:/deploy/." "$WORK" >/dev/null 2>&1 || { docker rm "$CID" >/dev/null 2>&1; fail "Release $VERSION carries no installation files (/deploy). It predates this installer; ask your supplier."; }
docker rm "$CID" >/dev/null 2>&1
[ -f "$WORK/$COMPOSE" ] && [ -f "$WORK/update.sh" ] || fail "Release $VERSION's installation files are incomplete."
cp "$WORK/$COMPOSE" "$WORK/update.sh" .

# 5. .env -- once.
say "---> Creating .env (database password generated here, never sent anywhere)"
PW=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)
umask 077
{
    say "POSTGRES_PASSWORD=$PW"
    say "# The release this server runs, written by setup_registry.sh / update.sh."
    say "# Do not edit: to update, run  sudo sh update.sh"
    say "APP_VERSION=$VERSION"
    say "LLM_VERSION=$LLM_V"
    say "DB_VERSION=$DB_V"
    if [ "$REGISTRY" != "$DEFAULT_REGISTRY" ]; then say "AICB_REGISTRY=$REGISTRY"; fi
} > .env
chmod 600 .env
say "  [ok] .env created -- keep a copy of it with your backups"

# 6. Check, pull, start.
say "---> Checking the configuration"
docker compose -f "$COMPOSE" config -q || fail "The configuration has an error (see above)."
say "---> Downloading images (first time: about 15 GB)"
docker compose -f "$COMPOSE" pull || fail "Download failed. Check internet access and the login."
say "---> Starting"
docker compose -f "$COMPOSE" up -d
wait_for_app

IP=$(hostname -I 2>/dev/null | awk '{print $1}')
say ""
say "  [ok] AISecurityAuditOps $VERSION is running."
say "       Open: http://${IP:-SERVER-IP}:8000"

# 7. The administrator's password. The application makes a random one on its
#    first start and prints it once, in its own log.
ADMIN_PW=$(docker compose -f "$COMPOSE" logs --no-color app 2>/dev/null \
    | grep -A2 "generated a random admin password" | tail -1 \
    | sed 's/^[^|]*|//; s/^[[:space:]]*//; s/[[:space:]]*$//')
if [ -n "$ADMIN_PW" ]; then
    printf 'AISecurityAuditOps first login\n  address:  http://%s:8000\n  username: admin\n  password: %s\nThen scan the QR code with an authenticator app on your phone.\nKeep this safe, then delete this file.\n' \
        "${IP:-SERVER-IP}" "$ADMIN_PW" > FIRST-LOGIN.txt
    chmod 600 FIRST-LOGIN.txt
    say ""
    say "  ================================================================"
    say "   ADMINISTRATOR LOGIN -- WRITE THIS DOWN NOW"
    say "     username:  admin"
    say "     password:  $ADMIN_PW"
    say "   (also saved in $(pwd)/FIRST-LOGIN.txt -- delete it once stored safely)"
    say "  ================================================================"
fi
docker compose -f "$COMPOSE" logs llm 2>/dev/null | grep "LLM ENTRYPOINT\] Detected" | tail -1 | sed 's/^.*\] /       AI model: /' || true
say ""
say "  Status:  docker compose -f $COMPOSE ps"
say "  Logs:    docker compose -f $COMPOSE logs -f app"
say "  Update:  sudo sh update.sh"
say "  Only port 8000 needs to be reachable from the network."
