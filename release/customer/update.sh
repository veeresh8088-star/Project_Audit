#!/bin/sh
# AISecurityAuditOps -- update an installation that pulls from Artifact Registry.
#
#   sudo sh update.sh              the newest release
#   sudo sh update.sh 1.3.0        that release -- also how to go back to an earlier one
#   sudo sh update.sh --yes ...    go ahead when it cannot tell whether an audit is
#                                  running (an installed release older than this check)
#
# Run it in the installation folder (where .env and docker-compose.registry.yml
# are). In order, and stopping at the first problem:
#
#   1. finds the release to install -- the app image tagged "stable" -- and, from
#      that app image's labels, the LLM and database versions that go with it
#   2. refuses while an audit is running: a restart would lose it
#   3. downloads them while the current release keeps running; an image this
#      site already has is not downloaded again
#   4. backs up the audit results, the uploaded evidence, .env, the compose file
#      and this script
#   5. puts in the release's compose file (it travels inside the app image, so it
#      always matches the images) and writes the three versions into .env
#   6. restarts; a component whose version did not change is left running
#   7. waits for the application to answer from the new release
#   8. if it does not, puts the previous release back and says so
#
# The database password in .env is never touched.
set -u

COMPOSE="docker-compose.registry.yml"
DEFAULT_REGISTRY="asia-south1-docker.pkg.dev/dhiware-technologies/aicyberauditbox-cmek"
VERSION_LABEL="org.opencontainers.image.version"
LLM_LABEL="com.dhiware.aicyberauditbox.llm-version"
DB_LABEL="com.dhiware.aicyberauditbox.db-version"
APP_CONTAINER="aicyberauditbox_app"
DB_CONTAINER="shakthidb_service"
WAIT_SECONDS="${AICB_UPDATE_WAIT_SECONDS:-600}"

YES=0
WANT=""
for a in "$@"; do
    case "$a" in
        --yes|-y) YES=1 ;;
        -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
        -*) printf 'Unknown option: %s\n' "$a"; exit 2 ;;
        *) WANT="$a" ;;
    esac
done

cd "$(dirname "$0")" || exit 1
HERE=$(pwd)

say()  { printf '  %s\n' "$*"; }
step() { printf '\n%s\n' "$*"; }
die()  { printf '\n  [X] %s\n\n' "$*"; exit 1; }

http_ok() {
    if command -v curl >/dev/null 2>&1; then curl -fs -o /dev/null "$1"; else wget -q -O /dev/null "$1"; fi
}
env_get()  { sed -n "s/^$1=//p" .env 2>/dev/null | tail -1; }
label_of() { docker image inspect -f "{{ index .Config.Labels \"$2\" }}" "$1" 2>/dev/null; }
valid()    { case "$1" in ""|"<no value>"|*[!0-9A-Za-z._-]*) return 1 ;; esac; return 0; }

# The application answers on port 8000 from the app image of release $1.
app_is() {
    img=$(docker inspect -f '{{.Config.Image}}' "$APP_CONTAINER" 2>/dev/null) || return 1
    [ "$img" = "$REGISTRY/app:$1" ] || return 1
    http_ok http://localhost:8000/
}
wait_for() {
    waited=0
    until app_is "$1"; do
        [ "$waited" -ge "$WAIT_SECONDS" ] && return 1
        sleep 5
        waited=$((waited + 5))
    done
    return 0
}

printf '%s\n' "==========================================================================="
printf '%s\n' "  AISecurityAuditOps -- update"
printf '%s\n' "==========================================================================="

command -v docker >/dev/null 2>&1 || die "Docker is not installed."
docker compose version >/dev/null 2>&1 || die "The Docker compose plugin is missing (docker-compose-plugin)."
docker info >/dev/null 2>&1 || die "Docker is not running, or this user may not use it. Run with sudo."
command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || die "Neither curl nor wget is installed."
[ -f .env ] || die "No .env in $HERE. Run this in the installation folder (where setup_registry.sh installed it)."
[ -f "$COMPOSE" ] || die "No $COMPOSE in $HERE. Run this in the installation folder."

REGISTRY="${AICB_REGISTRY:-$(env_get AICB_REGISTRY)}"
REGISTRY="${REGISTRY:-$DEFAULT_REGISTRY}"
CURRENT=$(env_get APP_VERSION)
CURRENT="${CURRENT:-unknown}"

# ------------------------------------------------------------- 1. which release
step "[1/7] Finding the release to install"
if [ -n "$WANT" ]; then
    TARGET="$WANT"
else
    docker pull -q "$REGISTRY/app:stable" >/dev/null \
        || die "Could not reach $REGISTRY/app:stable. Check internet access and the registry login
      (sudo sh setup_registry.sh /path/to/key.json logs in again)."
    TARGET=$(label_of "$REGISTRY/app:stable" "$VERSION_LABEL")
fi
valid "$TARGET" || die "Could not tell which release to install (got '$TARGET'). Name it: sudo sh update.sh 1.3.0"
if [ "$TARGET" = "$CURRENT" ]; then
    say "Already on release $CURRENT. Nothing changed."
    exit 0
fi
docker pull -q "$REGISTRY/app:$TARGET" >/dev/null || die "Release $TARGET is not in the registry ($REGISTRY/app:$TARGET). Nothing changed."
LLM_T=$(label_of "$REGISTRY/app:$TARGET" "$LLM_LABEL")
DB_T=$(label_of "$REGISTRY/app:$TARGET" "$DB_LABEL")
valid "$LLM_T" && valid "$DB_T" \
    || die "Release $TARGET does not say which LLM and database versions go with it, so it cannot be installed this way. Nothing changed."
LLM_C=$(env_get LLM_VERSION)
DB_C=$(env_get DB_VERSION)
say "Installed: $CURRENT (LLM ${LLM_C:-?}, database ${DB_C:-?})"
say "New:       $TARGET (LLM $LLM_T, database $DB_T)"

WORK=$(mktemp -d) || die "Cannot create a working folder."
trap 'rm -rf "$WORK"' EXIT
CID=$(docker create "$REGISTRY/app:$TARGET" 2>/dev/null) || die "Could not open the application image of $TARGET."
docker cp "$CID:/deploy/." "$WORK" >/dev/null 2>&1
GOT=$?
docker rm "$CID" >/dev/null 2>&1
[ "$GOT" -eq 0 ] && [ -f "$WORK/$COMPOSE" ] && [ -f "$WORK/update.sh" ] \
    || die "Release $TARGET carries no installation files (/deploy), so it cannot be installed this way. Nothing changed."
# Its compose file, read with this site's .env and the new versions.
new_compose() {
    APP_VERSION="$TARGET" LLM_VERSION="$LLM_T" DB_VERSION="$DB_T" \
        docker compose --project-directory "$HERE" -f "$WORK/$COMPOSE" "$@"
}
new_compose config -q || die "Release $TARGET's compose file does not accept this installation's .env (see above). Nothing changed."

# ------------------------------------------------------------- 2. running audits
step "[2/7] Checking that no audit is running"
if [ "$(docker inspect -f '{{.State.Running}}' "$APP_CONTAINER" 2>/dev/null)" = "true" ]; then
    N=$(docker exec "$APP_CONTAINER" python -c 'import json,urllib.request; print(json.load(urllib.request.urlopen("http://127.0.0.1:8000/api/system/running-audits", timeout=20))["running"])' 2>/dev/null)
    case "$N" in
        0) say "No audit is running." ;;
        ''|*[!0-9]*)
            say "Release $CURRENT cannot say whether an audit is running (it predates this check)."
            if [ "$YES" = 1 ]; then
                say "Going ahead (--yes)."
            elif [ -t 0 ]; then
                printf '  Make sure no audit is running, then type YES to continue: '
                ANSWER=""
                read -r ANSWER
                [ "$ANSWER" = "YES" ] || die "Stopped. Nothing changed."
            else
                die "Stopped. Make sure no audit is running, then run: sudo sh update.sh --yes"
            fi ;;
        *) die "$N audit(s) running. An update restarts the application and would lose them.
      Nothing changed. Run this again when they have finished." ;;
    esac
else
    say "The application is not running, so no audit is."
fi

# ------------------------------------------------------------- 3. download
step "[3/7] Downloading release $TARGET (the current release keeps running)"
new_compose pull || die "Download failed. Check internet access and the registry login. Nothing changed."

# ------------------------------------------------------------- 4. backup
step "[4/7] Backing up"
STAMP=$(date +%Y%m%d-%H%M%S)
BACKUP="$HERE/backups/before_${TARGET}_$STAMP"
( umask 077; mkdir -p "$BACKUP" ) || die "Cannot create $BACKUP."
cp .env "$COMPOSE" "$BACKUP/" || die "Cannot back up .env and $COMPOSE."
[ -f update.sh ] && cp update.sh "$BACKUP/"
if [ "$(docker inspect -f '{{.State.Running}}' "$DB_CONTAINER" 2>/dev/null)" = "true" ]; then
    # pg_dumpall: the audits live in shakthidb_master (and its replicas), not in
    # the database the compose file names.
    ( umask 077; docker exec "$DB_CONTAINER" pg_dumpall -U postgres -p 15234 > "$BACKUP/database.sql" 2>/dev/null ) \
        || die "The database backup failed. Nothing changed."
    SIZE=$(wc -c < "$BACKUP/database.sql" 2>/dev/null || echo 0)
    [ "$SIZE" -ge 1024 ] || die "The database backup came out empty. Nothing changed."
    grep -q "shakthidb_master" "$BACKUP/database.sql" \
        || die "The database backup has no shakthidb_master, where the audits live. Nothing changed.
      Saved for inspection: $BACKUP/database.sql"
    say "Audit results saved ($SIZE bytes)"
else
    say "The database is not running; there is nothing to back up from it."
fi
if docker inspect "$APP_CONTAINER" >/dev/null 2>&1; then
    docker cp "$APP_CONTAINER:/app/data" "$BACKUP/files" >/dev/null 2>&1 \
        || die "The evidence backup failed. Nothing changed."
    say "Uploaded evidence saved"
fi
say "Backup: $BACKUP"

# ------------------------------------------------------------- 5. new files
step "[5/7] Putting in release $TARGET's compose file and versions"
cp "$WORK/$COMPOSE" "$COMPOSE" || die "Cannot write $COMPOSE. Nothing else changed; the backup is in $BACKUP."
# Every line of .env is kept except the versions (and the comments about them).
{
    grep -v -E '^(APP_VERSION|LLM_VERSION|DB_VERSION)=|^# Versions to run|^# The release this server runs|^# Do not edit: to update' "$BACKUP/.env"
    printf '%s\n' "# The release this server runs, written by setup_registry.sh / update.sh."
    printf '%s\n' "# Do not edit: to update, run  sudo sh update.sh"
    printf '%s\n' "APP_VERSION=$TARGET" "LLM_VERSION=$LLM_T" "DB_VERSION=$DB_T"
} > .env.new && chmod 600 .env.new && mv .env.new .env \
    || { cp "$BACKUP/$COMPOSE" "$COMPOSE"; die "Cannot write .env. Put back as it was."; }

# ------------------------------------------------------------- 6. restart
step "[6/7] Restarting (a component whose version did not change keeps running)"
docker compose -f "$COMPOSE" up -d --remove-orphans
UP=$?

# ------------------------------------------------------------- 7. check
step "[7/7] Waiting for the application (up to $((WAIT_SECONDS / 60)) minutes)"
if [ "$UP" -eq 0 ] && wait_for "$TARGET"; then
    # The newest update script, for next time. mv, not cp: this script is the
    # one running, and the shell keeps reading the file it opened.
    cp "$WORK/update.sh" update.sh.new 2>/dev/null && mv update.sh.new update.sh
    printf '\n  [ok] Updated %s -> %s\n' "$CURRENT" "$TARGET"
    say "Backup of the previous release: $BACKUP"
    say "Keep it until this release has been used and looks right."
    exit 0
fi

# ------------------------------------------------------------- back to before
docker logs --tail 300 "$APP_CONTAINER" > "$BACKUP/app_failed_start.log" 2>&1
step "The application did not start on $TARGET. Putting $CURRENT back."
cp "$BACKUP/.env" .env && cp "$BACKUP/$COMPOSE" "$COMPOSE" \
    || die "Could not restore .env and $COMPOSE from $BACKUP. Copy them back by hand, then: docker compose -f $COMPOSE up -d"
docker compose -f "$COMPOSE" up -d --remove-orphans
if [ "$CURRENT" != "unknown" ] && wait_for "$CURRENT"; then
    die "Update failed, back on $CURRENT. Nothing was lost.
      Why it failed: $BACKUP/app_failed_start.log
      Backup taken before the update: $BACKUP"
fi
die "Update failed, and $CURRENT did not come back by itself either.
      Look at: docker compose -f $COMPOSE logs app
      The backup taken before the update: $BACKUP (database.sql, files/, .env, $COMPOSE)"
