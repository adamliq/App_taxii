#!/usr/bin/env bash
#
# Build, package and AppInspect-check licoryx_taxii.
#
# Usage (from anywhere; paths are resolved relative to the repo root):
#   scripts/build.sh                 # build + package + AppInspect (cloud tags)
#   SKIP_APPINSPECT=1 scripts/build.sh
#   VENV=/path/to/venv scripts/build.sh   # reuse an existing virtualenv
#
# Environment:
#   VENV             virtualenv to use. Default: <repo>/.venv (created if missing).
#   TA_VERSION       add-on version passed to ucc-gen. Default: 1.0.0
#   OUTPUT_DIR       ucc-gen build output. Default: <repo>/output
#   DIST_DIR         package output.       Default: <repo>/dist
#   SKIP_APPINSPECT  set to 1 to skip the AppInspect run.
#   SKIP_TESTS       set to 1 to skip pytest.
#
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

TA_NAME="licoryx_taxii"
TA_VERSION="${TA_VERSION:-1.0.0}"
SOURCE_DIR="${REPO_ROOT}/${TA_NAME}/package"
CONFIG="${REPO_ROOT}/${TA_NAME}/globalConfig.json"
OUTPUT_DIR="${OUTPUT_DIR:-${REPO_ROOT}/output}"
DIST_DIR="${DIST_DIR:-${REPO_ROOT}/dist}"
VENV="${VENV:-${REPO_ROOT}/.venv}"

log() { printf '[build] %s\n' "$*"; }

# --- Python environment -----------------------------------------------------
if [ ! -x "${VENV}/bin/python" ]; then
    log "creating virtualenv ${VENV}"
    python3 -m venv "${VENV}"
fi
# shellcheck disable=SC1091
. "${VENV}/bin/activate"

need_install=0
command -v ucc-gen >/dev/null 2>&1 || need_install=1
if [ "${SKIP_APPINSPECT:-0}" != "1" ]; then
    command -v splunk-appinspect >/dev/null 2>&1 || need_install=1
fi
if [ "${need_install}" = "1" ]; then
    log "installing build tooling into ${VENV}"
    python -m pip install --upgrade pip
    python -m pip install "splunk-add-on-ucc-framework>=6.6,<7" splunk-appinspect pytest
fi

# --- Unit tests (no Splunk required) -----------------------------------------
if [ "${SKIP_TESTS:-0}" != "1" ] && [ -d "${REPO_ROOT}/tests" ]; then
    command -v pytest >/dev/null 2>&1 || python -m pip install pytest
    log "running unit tests"
    python -m pytest -q "${REPO_ROOT}/tests"
fi

# --- ucc-gen build -----------------------------------------------------------
log "ucc-gen build -> ${OUTPUT_DIR}"
rm -rf "${OUTPUT_DIR}"
ucc-gen build \
    --source "${SOURCE_DIR}" \
    --config "${CONFIG}" \
    --ta-version "${TA_VERSION}" \
    -o "${OUTPUT_DIR}"

# Never ship bytecode caches.
find "${OUTPUT_DIR}" -name '__pycache__' -type d -prune -exec rm -rf {} +
find "${OUTPUT_DIR}" -name '*.pyc' -delete

# --- ucc-gen package ---------------------------------------------------------
log "ucc-gen package -> ${DIST_DIR}"
rm -rf "${DIST_DIR}"
mkdir -p "${DIST_DIR}"
ucc-gen package --path "${OUTPUT_DIR}/${TA_NAME}" -o "${DIST_DIR}"

PACKAGE="$(ls -1t "${DIST_DIR}/${TA_NAME}"-*.tar.gz | head -n 1)"
log "package: ${PACKAGE}"

# --- AppInspect (Splunk Cloud vetting) ----------------------------------------
if [ "${SKIP_APPINSPECT:-0}" != "1" ]; then
    log "splunk-appinspect (cloud tags, precert mode)"
    splunk-appinspect inspect "${PACKAGE}" \
        --mode precert \
        --included-tags cloud \
        --output-file "${DIST_DIR}/appinspect_report.json" \
        --data-format json
    python - "${DIST_DIR}/appinspect_report.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
summary = report.get("summary", {})
print("[build] AppInspect summary: " + json.dumps(summary, sort_keys=True))
failures = int(summary.get("failure", 0)) + int(summary.get("error", 0))
if failures:
    for app in report.get("reports", []):
        for group in app.get("groups", []):
            for check in group.get("checks", []):
                if check.get("result") in ("failure", "error"):
                    print("[build] %s: %s" % (check.get("result").upper(), check.get("name")))
                    for msg in check.get("messages", []):
                        print("          " + str(msg.get("message", ""))[:500])
    sys.exit(1)
PY
fi

log "done: ${PACKAGE}"
