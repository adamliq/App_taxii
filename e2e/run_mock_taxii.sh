#!/usr/bin/env bash
#
# Start the mock TAXII 2.0/2.1 server over HTTPS inside the Splunk container.
#
#   e2e/run_mock_taxii.sh            # (re)start on port 8443
#   e2e/run_mock_taxii.sh stop       # stop it
#
# - Generates (once) a self-signed CA and a server certificate for
#   "localhost" into e2e/certs/ on the host (gitignored).
# - Copies tests/mock_taxii_server.py + e2e/https_mock.py + the certs into
#   the container under /tmp/taxii_mock and runs it in the background with
#   Splunk's bundled python3 (nohup).
# - Verifies discovery with curl --cacert from inside the container.
#
# Writes the CA PEM path to e2e/certs/ca_path.txt (read by ui_create.js).
#
# Environment: CONTAINER (default splunk), MOCK_PORT (8443),
#              MOCK_USER (taxii), MOCK_PASS (taxiipass), NUM_OBJECTS (50).
set -euo pipefail

E2E_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${E2E_DIR}/.." && pwd)"
CONTAINER="${CONTAINER:-splunk}"
MOCK_PORT="${MOCK_PORT:-8443}"
MOCK_USER="${MOCK_USER:-taxii}"
MOCK_PASS="${MOCK_PASS:-taxiipass}"
NUM_OBJECTS="${NUM_OBJECTS:-50}"
CERT_DIR="${E2E_DIR}/certs"
REMOTE_DIR="/tmp/taxii_mock"
# Splunk's python needs its LD_LIBRARY_PATH, hence "splunk cmd".
PY="${MOCK_PYTHON:-/opt/splunk/bin/splunk cmd python3}"

log() { printf '[mock] %s\n' "$*"; }

dexec() { docker exec -u splunk "${CONTAINER}" bash -c "$1"; }

stop_mock() {
    dexec "if [ -f ${REMOTE_DIR}/mock.pid ]; then p=\$(cat ${REMOTE_DIR}/mock.pid); if grep -qa https_mock.py /proc/\$p/cmdline 2>/dev/null; then kill \$p 2>/dev/null || true; fi; rm -f ${REMOTE_DIR}/mock.pid; fi; pkill -f '[h]ttps_mock.py --cert'  2>/dev/null || true"
}

if [ "${1:-}" = "stop" ]; then
    stop_mock
    log "stopped"
    exit 0
fi

# --- certificates (host side) -------------------------------------------------
mkdir -p "${CERT_DIR}"
if [ ! -s "${CERT_DIR}/ca.pem" ] || [ ! -s "${CERT_DIR}/server.pem" ]; then
    log "generating CA + localhost server certificate in ${CERT_DIR}"
    (
        cd "${CERT_DIR}"
        openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
            -keyout ca.key -out ca.pem -subj "/CN=licoryx_taxii e2e test CA" \
            -addext "basicConstraints=critical,CA:TRUE" \
            -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
        openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr \
            -subj "/CN=localhost" 2>/dev/null
        cat > server.ext <<EXT
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EXT
        openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
            -days 825 -sha256 -extfile server.ext -out server.pem 2>/dev/null
        rm -f server.csr server.ext ca.srl
    )
fi
printf '%s\n' "${CERT_DIR}/ca.pem" > "${CERT_DIR}/ca_path.txt"

# --- copy into the container -------------------------------------------------
docker exec -u root "${CONTAINER}" bash -c "mkdir -p ${REMOTE_DIR} && chown splunk:splunk ${REMOTE_DIR}"
for f in "${REPO_ROOT}/tests/mock_taxii_server.py" "${E2E_DIR}/https_mock.py" \
         "${CERT_DIR}/ca.pem" "${CERT_DIR}/server.pem" "${CERT_DIR}/server.key"; do
    docker cp "${f}" "${CONTAINER}:${REMOTE_DIR}/"
done
docker exec -u root "${CONTAINER}" bash -c "chown -R splunk:splunk ${REMOTE_DIR} && chmod 600 ${REMOTE_DIR}/server.key"

# --- (re)start ----------------------------------------------------------------
stop_mock
sleep 1
log "starting mock TAXII server on https://localhost:${MOCK_PORT} (in container ${CONTAINER})"
dexec "cd ${REMOTE_DIR} && nohup ${PY} ${REMOTE_DIR}/https_mock.py \
    --cert ${REMOTE_DIR}/server.pem --key ${REMOTE_DIR}/server.key \
    --port ${MOCK_PORT} --username '${MOCK_USER}' --password '${MOCK_PASS}' \
    --num-objects ${NUM_OBJECTS} > ${REMOTE_DIR}/mock.log 2>&1 & echo \$! > ${REMOTE_DIR}/mock.pid"

# --- verify -------------------------------------------------------------------
ok=0
for _ in $(seq 1 20); do
    if dexec "curl -sf --cacert ${REMOTE_DIR}/ca.pem -u '${MOCK_USER}:${MOCK_PASS}' \
            -H 'Accept: application/taxii+json;version=2.1' \
            https://localhost:${MOCK_PORT}/taxii2/ > ${REMOTE_DIR}/discovery.json"; then
        ok=1; break
    fi
    sleep 1
done
if [ "${ok}" != "1" ]; then
    log "ERROR: mock server did not answer; log follows"
    dexec "cat ${REMOTE_DIR}/mock.log" || true
    exit 1
fi
log "discovery (2.1): $(dexec "cat ${REMOTE_DIR}/discovery.json")"
log "collections: $(dexec "curl -sf --cacert ${REMOTE_DIR}/ca.pem -u '${MOCK_USER}:${MOCK_PASS}' \
    -H 'Accept: application/taxii+json;version=2.1' https://localhost:${MOCK_PORT}/api1/collections/" \
    | python3 -c 'import json,sys; print([(c["title"], c["can_read"]) for c in json.load(sys.stdin)["collections"]])')"
code=$(dexec "curl -s -o /dev/null -w '%{http_code}' --cacert ${REMOTE_DIR}/ca.pem \
    https://localhost:${MOCK_PORT}/taxii2/" || true)
log "unauthenticated request -> HTTP ${code} (expected 401)"
log "CA bundle for the credential's CA field: ${CERT_DIR}/ca.pem"
log "ready: https://localhost:${MOCK_PORT}/taxii2/ (2.1), https://localhost:${MOCK_PORT}/taxii/ (2.0), user ${MOCK_USER}"
