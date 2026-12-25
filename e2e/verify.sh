#!/usr/bin/env bash
#
# Verify the e2e feed over REST (management port 8089):
#   | taxii2test feed=demo_feed
#   | taxii2feeds
#   search index=main sourcetype=taxii2:stix | stats count by stix_type   (polls up to ~3 min)
#   GET licoryx_taxii_sample ("Get sample"): success, limit cap, refusals, the
#       formatted STIX bundle (format=both / bundle, TAXII 2.1 and 2.0),
#       | taxii2fetch format=bundle, and no checkpoint change / nothing
#       indexed (feed disabled meanwhile)
#   the credential using an existing Splunk (ES) credential (from
#       e2e/ui_splunk_credential.js): only the reference is stored (conf
#       stanza, storage/passwords), the picker returns no secrets, FEED_ES
#       is healthy and | taxii2test passes, a rotated entry password gives an
#       authentication FAIL and restoring it a PASS, a deleted entry gives a
#       clear error in | taxii2test and at save (then it is recreated)
# and greps splunkd.log / licoryx_taxii logs (current Splunk start) for errors.
#
# Environment: SPLUNK_MGMT (https://localhost:8089), SPLUNK_USER (admin),
#   SPLUNK_PASSWORD (Chang3d!Pass), FEED_NAME (demo_feed), INDEX (main),
#   CONTAINER (splunk), EXPECTED_MIN (1), WAIT_SECONDS (180), CRED_NAME
#   (taxii_basic), FEED_URL (https://localhost:8443/taxii2/), ES_CRED (taxii_es),
#   FEED_ES (demo_feed_es), TAXII_USER (taxii), TAXII_PASS (taxiipass).
# NOTE: curl -k is used for the test container's default self-signed mgmt cert only.
set -uo pipefail

MGMT="${SPLUNK_MGMT:-https://localhost:8089}"
AUTH="${SPLUNK_USER:-admin}:${SPLUNK_PASSWORD:-Chang3d!Pass}"
FEED="${FEED_NAME:-demo_feed}"
INDEX="${INDEX:-main}"
CONTAINER="${CONTAINER:-splunk}"
EXPECTED_MIN="${EXPECTED_MIN:-1}"
WAIT_SECONDS="${WAIT_SECONDS:-180}"
APP="licoryx_taxii"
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
    curl -ks -u "${AUTH}" -o /tmp/licoryx_taxii_lookup.$$ -w '%{http_code}' -G \
        "${MGMT}/servicesNS/nobody/${APP}/$1" -d output_mode=json \
        --data-urlencode "url=$2" --data-urlencode "account=${CRED}"
    printf ' '; tr -d '\n' < /tmp/licoryx_taxii_lookup.$$; rm -f /tmp/licoryx_taxii_lookup.$$
}
for ep in licoryx_taxii_api_roots licoryx_taxii_collections; do
    res=$(lookup "${ep}" "https://localhost:9443/taxii2/")
    log "${ep} foreign origin -> $(printf '%s' "${res}" | cut -c1-300)"
    if [ "${res%% *}" = "400" ] && printf '%s' "${res}" | grep -q "is not configured for"; then
        ok "${ep} refuses credential ${CRED} for a foreign origin (400)"
    else
        bad "${ep} did not refuse credential ${CRED} for a foreign origin"
    fi
done
res=$(lookup licoryx_taxii_api_roots "${FEED_URL}")
if [ "${res%% *}" = "200" ] && printf '%s' "${res}" | grep -q '"value"'; then
    ok "licoryx_taxii_api_roots lists API roots for the credential's own server"
else
    log "own server -> $(printf '%s' "${res}" | cut -c1-300)"; bad "licoryx_taxii_api_roots failed for the credential's own server"
fi
FEED_EP="${MGMT}/servicesNS/nobody/${APP}/licoryx_taxii_taxii2_feed/${FEED}"
stored_root=$(curl -ks -u "${AUTH}" "${FEED_EP}?output_mode=json" | python3 -c \
    'import json,sys; print(json.load(sys.stdin)["entry"][0]["content"].get("api_root") or "")' 2>/dev/null)
if [ -n "${stored_root}" ]; then
    code=$(curl -ks -u "${AUTH}" -o /tmp/licoryx_taxii_edit.$$ -w '%{http_code}' "${FEED_EP}" \
        -d output_mode=json --data-urlencode "api_root=")
    body=$(tr -d '\n' < /tmp/licoryx_taxii_edit.$$ | cut -c1-300); rm -f /tmp/licoryx_taxii_edit.$$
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

# --- 3b. "Get sample" (GET licoryx_taxii_sample) ---------------------------------------
# The sample is read only: it must not change the feed's checkpoint or index
# anything.  The feed is disabled meanwhile so its own polls cannot change
# either, and re-enabled afterwards.
SAMPLE_EP="${MGMT}/servicesNS/nobody/${APP}/licoryx_taxii_sample"
sample() {  # args: curl -d/--data-urlencode pairs; prints "<http status> <body>"
    curl -ks -u "${AUTH}" -o /tmp/licoryx_taxii_sample.$$ -w '%{http_code}' -G "${SAMPLE_EP}" \
        -d output_mode=json -d count=0 "$@"
    printf ' '; tr -d '\n' < /tmp/licoryx_taxii_sample.$$; rm -f /tmp/licoryx_taxii_sample.$$
}
sample_summary() {  # stdin: "<status> <json>"; prints "count=.. limit=.. more=.. objects=.. version=.."
    python3 -c '
import json, sys
raw = sys.stdin.read().split(" ", 1)[1]
try:
    entries = json.loads(raw).get("entry", [])
except ValueError:
    print("non-json"); sys.exit(0)
summary = [e["content"] for e in entries if e["content"].get("kind") == "summary"]
objects = [e["content"] for e in entries if e["content"].get("kind") == "object"]
s = summary[0] if summary else {}
bad = [o.get("stix_id") for o in objects if not (o.get("type") and o.get("stix_id") and o.get("raw"))]
print("count=%s limit=%s more=%s objects=%d version=%s collection=%s incomplete=%d" % (
    s.get("count"), s.get("limit"), s.get("more"), len(objects), s.get("taxii_version"),
    s.get("collection_title"), len(bad)))
'
}
cp_state() {  # checkpoint fields of the feed that a poll would change
    search "| taxii2feeds | search name=\"${FEED}\" | eval cp=added_after.\"|\".objects_total.\"|\".last_run | fields cp" -1m | field_values cp
}
event_count() {
    search "search index=${INDEX} sourcetype=taxii2:stix | stats count" 0 | field_values count
}
feed_toggle() {  # $1 = enable|disable (UCC handlers take disabled=0/1, like the UI toggle)
    local flag=0; [ "$1" = "disable" ] && flag=1
    curl -ks -u "${AUTH}" -o /dev/null -w '%{http_code}' \
        "${MGMT}/servicesNS/nobody/${APP}/licoryx_taxii_taxii2_feed/${FEED}" -d "disabled=${flag}"
}
log "GET licoryx_taxii_sample (feed ${FEED} disabled meanwhile: HTTP $(feed_toggle disable))"
sleep 5
cp_before=$(cp_state); ev_before=$(event_count)

res=$(sample -d "feed=${FEED}" -d limit=3)
sum=$(printf '%s' "${res}" | sample_summary)
log "feed=${FEED} limit=3 -> ${res%% *} ${sum}"
if [ "${res%% *}" = "200" ] && printf '%s' "${sum}" | grep -q '^count=3 limit=3 more=1 objects=3 version=2\.[01] .* incomplete=0$'; then
    ok "sample of ${FEED}: 3 objects with type/id/raw, more=1"
else
    bad "sample of ${FEED} failed: ${res:0:300}"
fi

res=$(sample -d "feed=${FEED}" -d limit=500)
sum=$(printf '%s' "${res}" | sample_summary)
log "feed=${FEED} limit=500 -> ${res%% *} ${sum}"
if [ "${res%% *}" = "200" ] && printf '%s' "${sum}" | grep -q '^count=[0-9]* limit=100 ' \
        && [ "$(printf '%s' "${sum}" | sed -E 's/^count=([0-9]+).*/\1/')" -le 100 ]; then
    ok "sample limit capped at 100"
else
    bad "sample limit not capped: ${sum}"
fi

res=$(sample --data-urlencode "url=${FEED_URL}" --data-urlencode "account=${CRED}" \
    -d collection=Indicators -d limit=2 -d types=indicator -d added_after=30)
sum=$(printf '%s' "${res}" | sample_summary)
log "form values (url, account, collection=Indicators, types=indicator) -> ${res%% *} ${sum}"
if [ "${res%% *}" = "200" ] && printf '%s' "${sum}" | grep -q '^count=2 limit=2 .*collection=Indicators incomplete=0$'; then
    ok "sample with unsaved form values"
else
    bad "sample with unsaved form values failed: ${res:0:300}"
fi

res=$(sample --data-urlencode "url=https://localhost:9443/taxii2/" --data-urlencode "account=${CRED}" -d collection=Indicators)
log "foreign origin -> $(printf '%s' "${res}" | cut -c1-300)"
if [ "${res%% *}" = "400" ] && printf '%s' "${res}" | grep -q "is not configured for"; then
    ok "sample refuses credential ${CRED} for a foreign origin (400)"
else
    bad "sample did not refuse credential ${CRED} for a foreign origin"
fi

res=$(sample --data-urlencode "url=${FEED_URL}" --data-urlencode "account=${CRED}" -d collection=Restricted)
log "unreadable collection -> $(printf '%s' "${res}" | cut -c1-300)"
if [ "${res%% *}" = "400" ] && printf '%s' "${res}" | grep -q "Could not get a sample: .*can_read is false"; then
    ok "sample reports an unreadable collection (400 with hint)"
else
    bad "sample did not report the unreadable collection"
fi

res=$(sample -d "feed=${FEED}" --data-urlencode "url=${FEED_URL}")
if [ "${res%% *}" = "400" ] && printf '%s' "${res}" | grep -q "not both"; then
    ok "sample refuses feed= together with connection settings (400)"
else
    bad "sample accepted feed= with url=: ${res:0:300}"
fi

# Formatted STIX bundle: the objects as received, in a STIX bundle (2.0 adds
# spec_version), on the summary entry; format=bundle has no object entries.
bundle_check() {  # stdin: "<status> <json>"; $1 = expected objects, $2 = spec version
    python3 -c '
import json, re, sys
want, spec = int(sys.argv[1]), sys.argv[2]
status, raw = sys.stdin.read().split(" ", 1)
try:
    entries = json.loads(raw).get("entry", [])
except ValueError:
    print("non-json HTTP " + status); sys.exit(1)
s = [e["content"] for e in entries if e["content"].get("kind") == "summary"][0]
rows = [e["content"] for e in entries if e["content"].get("kind") == "object"]
b = json.loads(s["bundle"])
problems = []
if b.get("type") != "bundle" or not re.match(r"^bundle--[0-9a-f-]{36}$", b.get("id", "")):
    problems.append("not a bundle")
if len(b.get("objects", [])) != want or s.get("bundle_count") != str(want):
    problems.append("objects=%d" % len(b.get("objects", [])))
if (b.get("spec_version") == "2.0") != (spec == "2.0") or s.get("bundle_spec_version") != spec:
    problems.append("spec_version=%s" % b.get("spec_version"))
if "x_splunk_taxii2" in s["bundle"] or s["bundle"] != json.dumps(b, indent=2, ensure_ascii=False):
    problems.append("enriched or not pretty-printed")
if rows and [r["stix_id"] for r in rows] != [o["id"] for o in b["objects"]]:
    problems.append("rows and bundle differ")
print("; ".join(problems) or "ok rows=%d" % len(rows))
sys.exit(1 if problems else 0)
' "$1" "$2"
}
res=$(sample -d "feed=${FEED}" -d limit=3 -d format=both)
if out=$(printf '%s' "${res}" | bundle_check 3 2.1); then
    ok "sample format=both: STIX 2.1 bundle of the same 3 objects (${out})"
else
    bad "sample format=both: ${out} ${res:0:200}"
fi
res=$(sample --data-urlencode "url=${FEED_URL%taxii2/}taxii/" --data-urlencode "account=${CRED}" \
    -d taxii_version=2.0 -d collection=Indicators -d limit=2 -d format=bundle)
if out=$(printf '%s' "${res}" | bundle_check 2 2.0) && [ "${out}" = "ok rows=0" ]; then
    ok "sample format=bundle over TAXII 2.0: STIX 2.0 bundle (spec_version), no object entries"
else
    bad "sample format=bundle over TAXII 2.0: ${out} ${res:0:200}"
fi
res=$(sample -d "feed=${FEED}" -d limit=4 -d format=bundle)
if out=$(printf '%s' "${res}" | bundle_check 4 2.1) && [ "${out}" = "ok rows=0" ]; then
    ok "sample format=bundle over TAXII 2.1: STIX 2.1 bundle of 4 objects, no object entries"
else
    bad "sample format=bundle over TAXII 2.1: ${out} ${res:0:200}"
fi
res=$(sample -d "feed=${FEED}" -d format=xml)
if [ "${res%% *}" = "400" ] && printf '%s' "${res}" | grep -q "Invalid format 'xml'"; then
    ok "sample refuses an invalid format (400)"
else
    bad "sample accepted format=xml: ${res:0:300}"
fi
res=$(search "| taxii2fetch feed=\"${FEED}\" limit=4 format=bundle" -1m)
out=$(printf '%s' "${res}" | python3 -c '
import json, sys
doc = json.loads(sys.stdin.read())
rows = doc.get("results", [])
if len(rows) != 1:
    print("results=%d %s" % (len(rows), doc.get("messages"))); sys.exit(1)
r = rows[0]
b = json.loads(r["_raw"])
ok = (b["type"] == "bundle" and len(b["objects"]) == 4 and r.get("count") == "4"
      and r.get("kind") == "bundle" and "x_splunk_taxii2" not in r["_raw"]
      and r["_raw"] == json.dumps(b, indent=2, ensure_ascii=False))
print("ok" if ok else "unexpected bundle row: %s" % {k: v for k, v in r.items() if k != "_raw"})
sys.exit(0 if ok else 1)' 2>&1)
if [ "${out}" = "ok" ]; then
    ok "| taxii2fetch format=bundle: one result, _raw = pretty STIX bundle of 4 objects"
else
    bad "| taxii2fetch format=bundle: ${out:0:300}"
fi

sleep 10
cp_after=$(cp_state); ev_after=$(event_count)
log "checkpoint (added_after|objects_total|last_run): before=${cp_before} after=${cp_after}"
log "taxii2:stix events in index=${INDEX}: before=${ev_before} after=${ev_after}"
if [ -n "${cp_before}" ] && [ "${cp_before}" = "${cp_after}" ]; then
    ok "sample left the checkpoint unchanged"
else
    bad "checkpoint changed during the sample checks"
fi
if [ -n "${ev_before}" ] && [ "${ev_before}" = "${ev_after}" ]; then
    ok "sample indexed nothing (${ev_after} events before and after)"
else
    bad "events were indexed during the sample checks (${ev_before} -> ${ev_after})"
fi
log "feed ${FEED} re-enabled: HTTP $(feed_toggle enable)"

# --- 3c. credential using an existing Splunk (ES) credential ----------------------------
# Needs e2e/ui_splunk_credential.js (credential ES_CRED -> storage/passwords
# entry es_taxii:<TAXII_USER> in app search, feed FEED_ES).  Checks that
# Licoryx TAXII stores only the reference, that the picker never returns
# secrets, that the feed polls and | taxii2test passes with the referenced
# secret, that a rotation of the entry applies without editing Licoryx TAXII
# (wrong password -> authentication FAIL; restored -> PASS), and that a
# deleted entry gives a clear error in | taxii2test and at save.  FEED_ES is
# disabled during the rotation / missing-entry checks so no poll fails.
ES_CRED="${ES_CRED:-taxii_es}"
FEED_ES="${FEED_ES:-demo_feed_es}"
TAXII_USER="${TAXII_USER:-taxii}"
TAXII_PASS="${TAXII_PASS:-taxiipass}"
ES_REF="search:es_taxii:${TAXII_USER}"
ES_ENTRY="${MGMT}/servicesNS/nobody/search/storage/passwords/es_taxii%3A${TAXII_USER}%3A"
ACCT_EP="${MGMT}/servicesNS/nobody/${APP}/licoryx_taxii_account"
es_feed_toggle() {
    local flag=0; [ "$1" = "disable" ] && flag=1
    curl -ks -u "${AUTH}" -o /dev/null -w '%{http_code}' \
        "${MGMT}/servicesNS/nobody/${APP}/licoryx_taxii_taxii2_feed/${FEED_ES}" -d "disabled=${flag}"
}
es_test() {  # prints "step|check|status|detail|remediation" rows of | taxii2test feed=FEED_ES
    search "| taxii2test feed=${FEED_ES}" -1m | python3 -c '
import json, sys
try:
    doc = json.loads(sys.stdin.read())
except ValueError:
    sys.exit(0)
for r in doc.get("results", []):
    print("|".join(str(r.get(k, "")).replace("|", "/").replace("\n", " ")
                   for k in ("step", "check", "status", "detail", "remediation")))
'
}
es_all_pass() {  # stdin: es_test rows; true when there are rows and none FAIL / WARN
    awk -F'|' 'NF{n++} $3=="FAIL"||$3=="WARN"{bad++} END{exit !(n>=10 && !bad)}'
}
if [ "$(curl -ks -u "${AUTH}" -o /dev/null -w '%{http_code}' "${ACCT_EP}/${ES_CRED}?output_mode=json")" != "200" ]; then
    bad "credential ${ES_CRED} not found (run e2e/ui_splunk_credential.js first); existing Splunk credential checks skipped"
else
    # Only the reference is stored: the conf stanza and storage/passwords.
    stanza=$(docker exec -u splunk "${CONTAINER}" bash -c \
        "sed -n '/^\[${ES_CRED}\]/,/^\[/p' /opt/splunk/etc/apps/${APP}/local/${APP}_account.conf" 2>/dev/null)
    keys=$(printf '%s\n' "${stanza}" | sed -n 's/^\([a-z_]*\) = .*/\1/p' | sort | tr '\n' ' ')
    log "${APP}_account.conf [${ES_CRED}] keys: ${keys}"
    if printf '%s\n' "${stanza}" | grep -qx "credential_source = splunk" \
            && printf '%s\n' "${stanza}" | grep -qx "splunk_credential = ${ES_REF}" \
            && ! printf '%s\n' "${stanza}" | grep -qE '^(password|api_key) = .' \
            && ! printf '%s' "${stanza}" | grep -qF "${TAXII_PASS}"; then
        ok "conf stanza ${ES_CRED} holds only the reference ${ES_REF} (no password / API key, no secret)"
    else
        bad "conf stanza ${ES_CRED} is not a plain reference (keys: ${keys})"
    fi
    ucc=$(curl -ks -u "${AUTH}" "${MGMT}/servicesNS/-/-/storage/passwords?output_mode=json&count=0&f=realm&f=username" \
        | python3 -c 'import json,sys; n=sys.argv[1]; print(sum(1 for e in json.load(sys.stdin)["entry"] if "#licoryx_taxii#" in e["name"] and ":"+n+"``" in e["name"]))' "${ES_CRED}")
    if [ "${ucc}" = "0" ]; then
        ok "storage/passwords has no Licoryx TAXII secret entry for ${ES_CRED}"
    else
        bad "storage/passwords holds ${ucc} Licoryx TAXII secret entries for ${ES_CRED}"
    fi
    pick=$(curl -ks -u "${AUTH}" -w ' %{http_code}' \
        "${MGMT}/servicesNS/nobody/${APP}/licoryx_taxii_splunk_credentials?output_mode=json&count=0")
    if [ "${pick##* }" = "200" ] && printf '%s' "${pick}" | grep -qF "\"${ES_REF}\"" \
            && ! printf '%s' "${pick}" | grep -qF "${TAXII_PASS}" \
            && ! printf '%s' "${pick}" | grep -qE 'clear_password|encr_password|REST_CREDENTIAL'; then
        ok "picker endpoint lists ${ES_REF} and returns no secrets / internal entries"
    else
        bad "picker endpoint: missing ${ES_REF} or returned secrets / internal entries"
    fi

    # A role without list_storage_passwords sees neither the reference nor the
    # credential settings: picker, Credentials handler and configs/conf-* refuse.
    PROBE_USER="licoryx_probe_$$"
    PROBE_PASS=$(python3 -c 'import secrets; print("Pr0be-" + secrets.token_urlsafe(18))')
    code=$(curl -ks -u "${AUTH}" -o /dev/null -w '%{http_code}' "${MGMT}/services/authentication/users" \
        -d "name=${PROBE_USER}" -d roles=user --data-urlencode "password=${PROBE_PASS}")
    if [ "${code}" = "201" ]; then
        probe_leak=""
        for ep in "servicesNS/nobody/${APP}/licoryx_taxii_splunk_credentials" \
                  "servicesNS/nobody/${APP}/licoryx_taxii_account/${ES_CRED}" \
                  "servicesNS/nobody/${APP}/licoryx_taxii_account" \
                  "servicesNS/-/-/configs/conf-${APP}_account" \
                  "servicesNS/nobody/${APP}/configs/conf-${APP}_account/${ES_CRED}"; do
            body=$(curl -ks -u "${PROBE_USER}:${PROBE_PASS}" "${MGMT}/${ep}?output_mode=json&count=0")
            if printf '%s' "${body}" | grep -qE "es_taxii|\"${ES_CRED}\"|localhost:8443"; then
                probe_leak="${probe_leak} ${ep}"
            fi
        done
        curl -ks -u "${AUTH}" -o /dev/null -X DELETE "${MGMT}/services/authentication/users/${PROBE_USER}"
        if [ -z "${probe_leak}" ]; then
            ok "role 'user' cannot read ${ES_CRED} or its reference (picker, handler, configs/conf-*)"
        else
            bad "role 'user' can read credential settings via:${probe_leak}"
        fi
    else
        bad "could not create probe user (HTTP ${code}); permission probe skipped"
    fi
    unset PROBE_PASS

    # The feed polls with the referenced secret.
    health=""; deadline=$((SECONDS + WAIT_SECONDS))
    while [ "${SECONDS}" -lt "${deadline}" ]; do
        health=$(search "| taxii2feeds | search name=\"${FEED_ES}\" | eval h=health.\"|\".objects_total | fields h" -1m | field_values h)
        [ "${health%%|*}" = "ok" ] && [ "${health#*|}" -gt 0 ] 2>/dev/null && break
        sleep 10
    done
    if [ "${health%%|*}" = "ok" ] && [ "${health#*|}" -gt 0 ] 2>/dev/null; then
        ok "taxii2feeds: ${FEED_ES} health ok (objects_total ${health#*|})"
    else
        bad "taxii2feeds: ${FEED_ES} not healthy (health|objects_total = ${health:-<none>})"
    fi
    rows=$(es_test)
    if printf '%s\n' "${rows}" | es_all_pass \
            && printf '%s\n' "${rows}" | grep -q "^1|configuration|PASS|.*credential_source=splunk splunk_credential=${ES_REF}"; then
        ok "taxii2test feed=${FEED_ES}: all steps pass, step 1 shows credential_source=splunk"
    else
        printf '%s\n' "${rows}" | cut -c1-300 | sed 's/^/    /'; bad "taxii2test feed=${FEED_ES} did not pass"
    fi

    log "rotation / missing-entry checks (feed ${FEED_ES} disabled meanwhile: HTTP $(es_feed_toggle disable))"
    # Rotation: a wrong password in the entry -> authentication FAIL, restored -> PASS.
    code=$(curl -ks -u "${AUTH}" -o /dev/null -w '%{http_code}' "${ES_ENTRY}" -d password=wrong-rotated-secret)
    rows=$(es_test)
    auth_row=$(printf '%s\n' "${rows}" | grep '^6|authentication|')
    log "rotated (HTTP ${code}): $(printf '%s' "${auth_row}" | cut -c1-300)"
    if printf '%s' "${auth_row}" | grep -q "^6|authentication|FAIL|HTTP 401 .*splunk_credential=${ES_REF}|.*Credential Management"; then
        ok "rotated entry (wrong password): taxii2test authentication FAIL naming ${ES_REF}"
    else
        bad "rotated entry: taxii2test authentication did not FAIL with a clear message"
    fi
    code=$(curl -ks -u "${AUTH}" -o /dev/null -w '%{http_code}' "${ES_ENTRY}" --data-urlencode "password=${TAXII_PASS}")
    if [ "${code}" = "200" ] && es_test | es_all_pass; then
        ok "restored entry: taxii2test passes again without editing ${ES_CRED}"
    else
        bad "restored entry (HTTP ${code}): taxii2test does not pass"
    fi

    # Missing entry: clear error in | taxii2test and at save.
    code=$(curl -ks -u "${AUTH}" -o /dev/null -w '%{http_code}' -X DELETE "${ES_ENTRY}")
    row1=$(es_test | grep '^1|configuration|')
    log "entry deleted (HTTP ${code}): $(printf '%s' "${row1}" | cut -c1-300)"
    if printf '%s' "${row1}" | grep -q "^1|configuration|FAIL|The Splunk credential referenced by credential '${ES_CRED}' was not found.*|.*Configuration > Credentials" \
            && ! printf '%s' "${row1}" | grep -qE "es_taxii|in app 'search'"; then
        ok "missing entry: taxii2test FAILs at step 1 with a clear message naming only ${ES_CRED}"
    else
        bad "missing entry: taxii2test step 1 did not FAIL clearly"
    fi
    res=$(curl -ks -u "${AUTH}" -w ' %{http_code}' "${ACCT_EP}/${ES_CRED}" -d output_mode=json \
        --data-urlencode "splunk_credential=${ES_REF}")
    if [ "${res##* }" = "400" ] && printf '%s' "${res}" | grep -q "Could not use the existing Splunk credential: .*was not found"; then
        ok "missing entry: saving ${ES_CRED} is refused (400) with a clear message"
    else
        log "save -> $(printf '%s' "${res}" | tail -c 300)"; bad "missing entry: saving ${ES_CRED} was not refused"
    fi
    curl -ks -u "${AUTH}" -o /dev/null "${MGMT}/servicesNS/nobody/search/storage/passwords" \
        -d "name=${TAXII_USER}" -d realm=es_taxii --data-urlencode "password=${TAXII_PASS}"
    curl -ks -u "${AUTH}" -o /dev/null "${ES_ENTRY}/acl" -d sharing=global -d owner=nobody
    if es_test | es_all_pass; then
        ok "entry recreated: taxii2test passes again"
    else
        bad "entry recreated: taxii2test does not pass"
    fi
    log "feed ${FEED_ES} re-enabled: HTTP $(es_feed_toggle enable)"
fi

# --- 4. logs ---
# splunkd.log is scanned from the last "Splunkd starting" line only (the
# current install). Ignored: UCC's 404 "Could not find object" lines from
# ui_create.js --reset, and the rejections that ui_create.js (verify-on-save)
# step 2b (foreign-origin lookup, blanked API root) and the sample of the
# Restricted collection (step 3b, ui_sample.js) provoke on purpose
# (splunkd logs every rejected admin request as ERROR). In the add-on's own
# logs, the taxii2fetch error from ui_sample.js step (c) (dashboard opened with
# added_after=garbage to check the error title) is ignored too.
log "errors in licoryx_taxii / splunkd logs (container ${CONTAINER})"
# licoryx_taxii logs: "log_level=ERROR" lines written since splunkd started.
started=$(curl -ks -u "${AUTH}" "${MGMT}/services/server/info?output_mode=json" | python3 -c \
    'import json,sys; print(json.load(sys.stdin)["entry"][0]["content"].get("startup_time") or 0)' 2>/dev/null)
ta_err=$(docker exec -u splunk "${CONTAINER}" bash -c \
    "grep -hE 'log_level=(ERROR|CRITICAL) ' /opt/splunk/var/log/splunk/licoryx_taxii*.log 2>/dev/null" \
    | grep -v "command=taxii2fetch action=error .*Invalid added_after 'garbage'" \
    | python3 -c '
import calendar, sys, time
since = float(sys.argv[1] or 0)
for line in sys.stdin:
    try:
        when = calendar.timegm(time.strptime(line[:19], "%Y-%m-%d %H:%M:%S"))  # container logs in UTC
    except ValueError:
        continue
    if when >= since:
        sys.stdout.write(line[:400].rstrip() + "\n")
' "${started:-0}" | tail -n 20 || true)
sd_err=$(docker exec -u splunk "${CONTAINER}" bash -c \
    "awk '/ loader .* Splunkd starting/{buf=\"\"} {buf=buf \$0 \"\\n\"} END{printf \"%s\", buf}' /opt/splunk/var/log/splunk/splunkd.log 2>/dev/null \\
     | grep -hiE 'ERROR.*(taxii|licoryx_taxii)' \\
     | grep -v 'Could not find object id=' \\
     | grep -v 'AdminManagerExternal .* Could not verify the TAXII feed' \\
     | grep -v 'AdminManagerExternal .* is not configured for https://localhost:9443' \\
     | grep -v 'AdminManagerExternal .* The API root was cleared' \\
     | grep -v \"AdminManagerExternal .* Could not get a sample: Collection 'Restricted'\" \\
     | grep -v \"AdminManagerExternal .* Could not use the existing Splunk credential: The Splunk credential referenced by credential '${ES_CRED}' was not found\" | tail -n 20 | cut -c1-400" || true)
ta_files=$(docker exec -u splunk "${CONTAINER}" bash -c "ls /opt/splunk/var/log/splunk/ | grep -i taxii" || true)
log "ta log files: $(echo ${ta_files})"
if [ -n "${ta_err}" ]; then printf '%s\n' "${ta_err}" | sed 's/^/    /'; bad "ERROR lines in licoryx_taxii logs"; else ok "no ERROR lines in licoryx_taxii logs"; fi
if [ -n "${sd_err}" ]; then printf '%s\n' "${sd_err}" | sed 's/^/    /'; bad "taxii-related ERROR lines in splunkd.log"; else ok "no taxii-related ERROR lines in splunkd.log"; fi

# --- summary ---------------------------------------------------------------------
echo
echo "================ e2e verify summary ================"
for line in "${SUMMARY[@]}"; do echo "  ${line}"; done
echo "  ${PASS_N} passed, ${FAIL_N} failed"
[ "${FAIL_N}" -eq 0 ]
