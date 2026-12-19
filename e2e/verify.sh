#!/usr/bin/env bash
#
# Verify the e2e feed over REST (management port 8089):
#   | taxii2test feed=demo_feed
#   | taxii2feeds
#   search index=main sourcetype=taxii2:stix | stats count by stix_type   (polls up to ~3 min)
# and greps splunkd.log / ta_taxii2 logs in the container for errors.
#
# Environment: SPLUNK_MGMT (https://localhost:8089), SPLUNK_USER (admin),
#   SPLUNK_PASSWORD (Chang3d!Pass), FEED_NAME (demo_feed), INDEX (main),
#   CONTAINER (splunk), EXPECTED_MIN (1), WAIT_SECONDS (180), CRED_NAME
#   (taxii_basic), FEED_URL (https://localhost:8443/taxii2/).
# NOTE: curl -k is used for the test container's default self-signed mgmt cert only.
set -uo pipefail

MGMT="${SPLUNK_MGMT:-https://localhost:8089}"
AUTH="${SPLUNK_USER:-admin}:${SPLUNK_PASSWORD:-Chang3d!Pass}"
FEED="${FEED_NAME:-demo_feed}"
INDEX="${INDEX:-main}"
CONTAINER="${CONTAINER:-splunk}"
EXPECTED_MIN="${EXPECTED_MIN:-1}"
WAIT_SECONDS="${WAIT_SECONDS:-180}"
APP="TA-taxii2"
CRED="${CRED_NAME:-taxii_basic}"
FEED_URL="${FEED_URL:-https://localhost:8443/taxii2/}"

PASS_N=0; FAIL_N=0; SUMMARY=()
ok()   { PASS_N=$((PASS_N+1)); SUMMARY+=("PASS  $*"); printf '[verify] PASS %s\n' "$*"; }
bad()  { FAIL_N=$((FAIL_N+1)); SUMMARY+=("FAIL  $*"); printf '[verify] FAIL %s\n' "$*"; }
log()  { printf '[verify] %s\n' "$*"; }

# Run a oneshot search in the app context; prints results as JSON lines.
search() {
    curl -ks -u "${AUTH}" "${MGMT}/servicesNS/admin/${APP}/search/jobs" \
        --data-urlencode "search=$1" \
        -d exec_mode=oneshot -d output_mode=json -d count=0 \
        -d earliest_time="${2:-0}" -d latest_time=now
}

table() {  # pretty-print oneshot JSON results (no secrets are returned by these commands)
    python3 -c '
import json, sys
raw = sys.stdin.read()
try:
    doc = json.loads(raw)
except ValueError:
    print("    (non-JSON response) " + raw[:400]); sys.exit(0)
for m in doc.get("messages", []):
    print("    [%s] %s" % (m.get("type"), m.get("text")))
for row in doc.get("results", []):
    print("    " + "  ".join("%s=%s" % (k, v) for k, v in sorted(row.items()) if not k.startswith("_") ))
'
}

field_values() {  # $1 = field name; prints that field from each result row
    python3 -c '
import json, sys
try:
    doc = json.loads(sys.stdin.read())
except ValueError:
    sys.exit(0)
for row in doc.get("results", []):
    v = row.get(sys.argv[1])
    if v is not None:
        print(v if not isinstance(v, list) else ",".join(v))
' "$1"
}

# --- 1. connection test -------------------------------------------------------
log "| taxii2test feed=${FEED}"
out=$(search "| taxii2test feed=${FEED}" -1m)
printf '%s' "${out}" | table
statuses=$(printf '%s' "${out}" | field_values status | sort | uniq -c | awk '{printf "%s%s=%s", (NR>1?" ":""), $2, $1}')
log "step statuses: ${statuses:-<none>}"
if [ -z "${statuses}" ]; then
    bad "taxii2test returned no rows"
elif printf '%s' "${out}" | field_values status | grep -qiE '^(fail|error)'; then
    bad "taxii2test reported failing steps (${statuses})"
else
    ok "taxii2test (${statuses})"
fi

# --- 2. feed list / health ------------------------------------------------------
log "| taxii2feeds"
out=$(search "| taxii2feeds" -1m)
printf '%s' "${out}" | table
if printf '%s' "${out}" | field_values name | grep -qx "${FEED}"; then
    ok "taxii2feeds lists ${FEED}"
else
    bad "taxii2feeds does not list ${FEED}"
fi

# --- 2b. credential binding of the form's lookups / edit guard -----------------
# The lookups are GET endpoints (no CSRF form key in Splunk Web), so a stored
# credential must only ever be sent to its own server: a foreign origin is
# refused with HTTP 400 before any outbound request.
lookup() {  # $1 = endpoint, $2 = url; prints "<http status> <body>"
    curl -ks -u "${AUTH}" -o /tmp/ta_taxii2_lookup.$$ -w '%{http_code}' -G \
        "${MGMT}/servicesNS/nobody/${APP}/$1" -d output_mode=json \
        --data-urlencode "url=$2" --data-urlencode "account=${CRED}"
    printf ' '; tr -d '\n' < /tmp/ta_taxii2_lookup.$$; rm -f /tmp/ta_taxii2_lookup.$$
}
for ep in ta_taxii2_api_roots ta_taxii2_collections; do
    res=$(lookup "${ep}" "https://localhost:9443/taxii2/")
    log "${ep} foreign origin -> $(printf '%s' "${res}" | cut -c1-300)"
    if [ "${res%% *}" = "400" ] && printf '%s' "${res}" | grep -q "is not configured for"; then
        ok "${ep} refuses credential ${CRED} for a foreign origin (400)"
    else
        bad "${ep} did not refuse credential ${CRED} for a foreign origin"
    fi
done
res=$(lookup ta_taxii2_api_roots "${FEED_URL}")
if [ "${res%% *}" = "200" ] && printf '%s' "${res}" | grep -q '"value"'; then
    ok "ta_taxii2_api_roots lists API roots for the credential's own server"
else
    log "own server -> $(printf '%s' "${res}" | cut -c1-300)"; bad "ta_taxii2_api_roots failed for the credential's own server"
fi
FEED_EP="${MGMT}/servicesNS/nobody/${APP}/ta_taxii2_taxii2_feed/${FEED}"
stored_root=$(curl -ks -u "${AUTH}" "${FEED_EP}?output_mode=json" | python3 -c \
    'import json,sys; print(json.load(sys.stdin)["entry"][0]["content"].get("api_root") or "")' 2>/dev/null)
if [ -n "${stored_root}" ]; then
    code=$(curl -ks -u "${AUTH}" -o /tmp/ta_taxii2_edit.$$ -w '%{http_code}' "${FEED_EP}" \
        -d output_mode=json --data-urlencode "api_root=")
    body=$(tr -d '\n' < /tmp/ta_taxii2_edit.$$ | cut -c1-300); rm -f /tmp/ta_taxii2_edit.$$
    after=$(curl -ks -u "${AUTH}" "${FEED_EP}?output_mode=json" | python3 -c \
        'import json,sys; print(json.load(sys.stdin)["entry"][0]["content"].get("api_root") or "")' 2>/dev/null)
    if [ "${code}" = "400" ] && printf '%s' "${body}" | grep -q "API root was cleared" \
            && [ "${after}" = "${stored_root}" ]; then
        ok "edit blanking the stored API root is refused (api_root kept: ${after})"
    else
        log "edit -> ${code} ${body} (api_root now '${after}')"
        bad "edit blanking the stored API root was not refused"
    fi
else
    log "feed ${FEED} has no stored API root; edit-guard check skipped"
fi

# --- 3. ingestion -----------------------------------------------------------------
q="search index=${INDEX} sourcetype=taxii2:stix | stats count by stix_type"
log "${q}  (waiting up to ${WAIT_SECONDS}s)"
deadline=$(( $(date +%s) + WAIT_SECONDS ))
total=0
while :; do
    out=$(search "${q}" 0)
    total=$(printf '%s' "${out}" | field_values count | awk '{s+=$1} END {print s+0}')
    if [ "${total}" -ge "${EXPECTED_MIN}" ] || [ "$(date +%s)" -ge "${deadline}" ]; then break; fi
    sleep 10
done
printf '%s' "${out}" | table
if [ "${total}" -ge "${EXPECTED_MIN}" ]; then
    ok "ingested ${total} STIX objects into index=${INDEX}"
else
    bad "no taxii2:stix events in index=${INDEX} after ${WAIT_SECONDS}s"
fi

# --- 4. logs ---
# splunkd.log is scanned from the last "Splunkd starting" line only (the
# current install). Ignored: UCC's 404 "Could not find object" lines from
# ui_create.js --reset, and the rejections that ui_create.js (verify-on-save)
# and step 2b (foreign-origin lookup, blanked API root) provoke on purpose
# (splunkd logs every rejected admin request as ERROR).
log "errors in ta_taxii2 / splunkd logs (container ${CONTAINER})"
ta_err=$(docker exec -u splunk "${CONTAINER}" bash -c \
    "grep -hE ' (ERROR|CRITICAL) ' /opt/splunk/var/log/splunk/ta_taxii2*.log 2>/dev/null | tail -n 20" || true)
sd_err=$(docker exec -u splunk "${CONTAINER}" bash -c \
    "awk '/ loader .* Splunkd starting/{buf=\"\"} {buf=buf \$0 \"\\n\"} END{printf \"%s\", buf}' /opt/splunk/var/log/splunk/splunkd.log 2>/dev/null \\
     | grep -hiE 'ERROR.*(taxii|TA-taxii2)' \\
     | grep -v 'Could not find object id=' \\
     | grep -v 'AdminManagerExternal .* Could not verify the TAXII feed' \\
     | grep -v 'AdminManagerExternal .* is not configured for https://localhost:9443' \\
     | grep -v 'AdminManagerExternal .* The API root was cleared' | tail -n 20 | cut -c1-400" || true)
ta_files=$(docker exec -u splunk "${CONTAINER}" bash -c "ls /opt/splunk/var/log/splunk/ | grep -i taxii" || true)
log "ta log files: $(echo ${ta_files})"
if [ -n "${ta_err}" ]; then printf '%s\n' "${ta_err}" | sed 's/^/    /'; bad "ERROR lines in ta_taxii2 logs"; else ok "no ERROR lines in ta_taxii2 logs"; fi
if [ -n "${sd_err}" ]; then printf '%s\n' "${sd_err}" | sed 's/^/    /'; bad "taxii-related ERROR lines in splunkd.log"; else ok "no taxii-related ERROR lines in splunkd.log"; fi

# --- summary ---------------------------------------------------------------------
echo
echo "================ e2e verify summary ================"
for line in "${SUMMARY[@]}"; do echo "  ${line}"; done
echo "  ${PASS_N} passed, ${FAIL_N} failed"
[ "${FAIL_N}" -eq 0 ]
