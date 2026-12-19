#!/usr/bin/env bash
#
# Install (or upgrade) a built licoryx_taxii package into the Splunk container,
# restart Splunk and wait for the management port.
#
#   e2e/install_app.sh [path/to/licoryx_taxii-x.y.z.tar.gz]
#
# Environment: CONTAINER (default splunk), SPLUNK_PASSWORD (default Chang3d!Pass),
#              PACKAGE (alternative to the positional argument).
#
# NOTE: curl -k against https://localhost:8089 is used here only because the
# test container's management port has Splunk's default self-signed cert.
set -euo pipefail

CONTAINER="${CONTAINER:-splunk}"
SPLUNK_PASSWORD="${SPLUNK_PASSWORD:-Chang3d!Pass}"
DEFAULT_PKG="/tmp/claude-0/s/259402664955/scratchpad/dist/licoryx_taxii-1.0.0.tar.gz"
PACKAGE="${1:-${PACKAGE:-${DEFAULT_PKG}}}"
MGMT="${MGMT_URL:-https://localhost:8089}"

log() { printf '[install] %s\n' "$*"; }

[ -f "${PACKAGE}" ] || { log "package not found: ${PACKAGE}"; exit 1; }

wait_for_mgmt() {
    log "waiting for ${MGMT} ..."
    for _ in $(seq 1 120); do
        if curl -ks -o /dev/null -u "admin:${SPLUNK_PASSWORD}" -w '%{http_code}' \
                "${MGMT}/services/server/info" 2>/dev/null | grep -q '^200$'; then
            log "splunkd is up"
            return 0
        fi
        sleep 5
    done
    log "ERROR: splunkd did not come back within 10 minutes"
    return 1
}

wait_for_mgmt

REMOTE="/tmp/$(basename "${PACKAGE}")"
log "copying ${PACKAGE} -> ${CONTAINER}:${REMOTE}"
docker cp "${PACKAGE}" "${CONTAINER}:${REMOTE}"
docker exec -u root "${CONTAINER}" chown splunk:splunk "${REMOTE}"

log "installing (splunk install app -update 1)"
docker exec -u splunk "${CONTAINER}" /opt/splunk/bin/splunk install app "${REMOTE}" \
    -update 1 -auth "admin:${SPLUNK_PASSWORD}"

log "restarting splunk"
# Restart through the CLI; if the CLI restart hangs the container keeps running.
docker exec -u splunk "${CONTAINER}" /opt/splunk/bin/splunk restart --answer-yes --no-prompt \
    > /dev/null 2>&1 || true
sleep 5
wait_for_mgmt

ver=$(curl -ks -u "admin:${SPLUNK_PASSWORD}" \
    "${MGMT}/services/apps/local/licoryx_taxii?output_mode=json" \
    | python3 -c 'import json,sys; e=json.load(sys.stdin)["entry"][0]["content"]; print(e.get("version"), "disabled=%s" % e.get("disabled"))')
log "installed licoryx_taxii ${ver}"

# Wait for Splunk Web too (the UI test needs it).
for _ in $(seq 1 60); do
    if curl -s -o /dev/null -w '%{http_code}' http://localhost:8000/en-US/account/login \
            | grep -q '^200$'; then
        log "Splunk Web is up at http://localhost:8000"
        exit 0
    fi
    sleep 5
done
log "WARNING: Splunk Web did not answer on :8000"
