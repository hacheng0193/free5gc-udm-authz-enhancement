#!/usr/bin/env bash
# =============================================================================
#  test_udm_sdm_authz_matrix_compact.sh
#  Compact UDM nudm-sdm authorization matrix demo for free5GC-compose local labs.
#
#  Usage:
#    ./test_udm_sdm_authz_matrix_compact.sh --mode after
#    ./test_udm_sdm_authz_matrix_compact.sh --mode before
#
#  Modes:
#    before  Expected vulnerable behavior: any NF with a nudm-sdm token can
#            POST/PATCH/DELETE SDM subscriptions.
#    after   Expected fixed behavior: UDM enforces nfInstanceId + method matrix.
# =============================================================================

set -euo pipefail

# ── Terminal colors ───────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; DIM='\033[2m'; NC='\033[0m'

# ── Lab configuration ────────────────────────────────────────────────────────
NRF_CONTAINER="${NRF_CONTAINER:-nrf}"
UDM_CONTAINER="${UDM_CONTAINER:-udm}"
VICTIM_IMSI="${VICTIM_IMSI:-imsi-208930000000003}"
CALLBACK_URL="${CALLBACK_URL:-http://127.0.0.1:9999/sdm-cb}"
EXPECT_MODE="${EXPECT_MODE:-after}"   # before | after
VERBOSE="${VERBOSE:-0}"
NO_COLOR="${NO_COLOR:-0}"

UNLISTED_NF_ID="${UNLISTED_NF_ID:-b84c4f0a-6010-4972-8480-e44e625b9ee9}"
FULL_ACCESS_NF_ID="b84c4f0a-6010-4972-8480-e44e625b9ee1"

ALLOWLIST_INSTANCES=(
    "b84c4f0a-6010-4972-8480-e44e625b9ee1:POST,PATCH,DELETE"
    "b84c4f0a-6010-4972-8480-e44e625b9ee2:POST,DELETE"
    "b84c4f0a-6010-4972-8480-e44e625b9ee3:POST,PATCH"
)
METHODS=(POST PATCH DELETE)

PASS_COUNT=0
FAIL_COUNT=0
WARN_COUNT=0
CREATED_SUBS=""
LAST_TOKEN=""
LAST_SUB_ID=""
CLEANUP_TOKEN=""
NRF_IP=""
UDM_IP=""

# ── CLI ──────────────────────────────────────────────────────────────────────
usage() {
    cat <<EOF_USAGE
Usage: $0 [--mode before|after] [--verbose] [--no-color]

Options:
  -m, --mode      Expected result profile. Default: after
                  before = vulnerable behavior, token allows all operations
                  after  = fixed behavior, UDM authorization matrix enforced
  -v, --verbose   Print detailed HTTP/setup progress to stderr
      --no-color  Disable ANSI color
  -h, --help      Show this help

Environment overrides:
  NRF_CONTAINER, UDM_CONTAINER, VICTIM_IMSI, CALLBACK_URL,
  UNLISTED_NF_ID, EXPECT_MODE, VERBOSE, NO_COLOR
EOF_USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -m|--mode)
            EXPECT_MODE="${2:-}"; shift 2 ;;
        --mode=*)
            EXPECT_MODE="${1#*=}"; shift ;;
        -v|--verbose)
            VERBOSE=1; shift ;;
        --no-color)
            NO_COLOR=1; shift ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2 ;;
    esac
done

if [[ "$EXPECT_MODE" != "before" && "$EXPECT_MODE" != "after" ]]; then
    echo "Invalid --mode: ${EXPECT_MODE}. Use 'before' or 'after'." >&2
    exit 2
fi

if [[ "$NO_COLOR" == "1" ]]; then
    RED=''; GREEN=''; YELLOW=''; CYAN=''; BOLD=''; DIM=''; NC=''
fi

# ── Output helpers ───────────────────────────────────────────────────────────
log() { [[ "$VERBOSE" == "1" ]] && echo -e "${DIM}$*${NC}" >&2 || true; }
section() { echo -e "\n${BOLD}$*${NC}"; }
pass_mark() { echo -e "${GREEN}PASS${NC}"; }
fail_mark() { echo -e "${RED}FAIL${NC}"; }
warn_mark() { echo -e "${YELLOW}WARN${NC}"; }

print_header() {
    printf "%-6s %-12s %-38s %-7s %-8s %-8s %s\n" "RESULT" "CASE" "NF" "METHOD" "EXPECT" "ACTUAL" "NOTE"
    printf "%-6s %-12s %-38s %-7s %-8s %-8s %s\n" "------" "------------" "--------------------------------------" "-------" "--------" "--------" "----"
}

record_result() {
    local case_name="$1"
    local nf_id="$2"
    local method="$3"
    local expected="$4"
    local actual="$5"
    local note="${6:-}"
    local result

    actual="${actual:-<none>}"
    if [[ "$actual" == "$expected" ]]; then
        PASS_COUNT=$((PASS_COUNT + 1))
        result="$(pass_mark)"
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
        result="$(fail_mark)"
    fi

    printf "%-17b %-12s %-38s %-7s %-8s %-8s %s\n" \
        "$result" "$case_name" "$nf_id" "$method" "$expected" "$actual" "$note"
}

record_setup_warn() {
    WARN_COUNT=$((WARN_COUNT + 1))
    [[ "$VERBOSE" == "1" ]] && echo -e "${YELLOW}[WARN]${NC} $*" >&2 || true
}

record_setup_fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    echo -e "${RED}[SETUP FAIL]${NC} $*" >&2
}

# ── HTTP/helpers ─────────────────────────────────────────────────────────────
get_container_ip() {
    local name="$1"
    docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name" 2>/dev/null | head -n1
}

http_status() {
    echo "$1" | grep -m1 "^HTTP/" | awk '{print $2}'
}

json_get_access_token() {
    python3 -c '
import json, sys
try:
    print(json.load(sys.stdin).get("access_token", ""))
except Exception:
    print("")
' 2>/dev/null
}

extract_subscription_id() {
    python3 -c '
import json, re, sys
raw = sys.stdin.read()
headers, _, body = raw.partition("\r\n\r\n")
if not body:
    headers, _, body = raw.partition("\n\n")
for source in (body, raw):
    try:
        data = json.loads(source.strip())
        value = data.get("subscriptionId") or data.get("subscriptionid")
        if value:
            print(value)
            raise SystemExit
    except Exception:
        pass
for pattern in (r"subscriptionId\"\s*:\s*\"?([A-Za-z0-9._:-]+)", r"/sdm-subscriptions/([A-Za-z0-9._:-]+)"):
    match = re.search(pattern, raw)
    if match:
        print(match.group(1))
        raise SystemExit
print("")
' 2>/dev/null
}

method_is_allowed() {
    local method="$1"
    local allowed_csv="$2"
    case ",${allowed_csv}," in
        *",${method},"*) return 0 ;;
        *) return 1 ;;
    esac
}

expected_for_method() {
    local method="$1"
    case "$method" in
        POST) echo "201" ;;
        PATCH) echo "200" ;;
        DELETE) echo "204" ;;
        *) echo "" ;;
    esac
}

expected_status_for() {
    local nf_class="$1"   # unlisted | allowlisted
    local method="$2"
    local allowed_csv="${3:-}"

    if [[ "$EXPECT_MODE" == "before" ]]; then
        expected_for_method "$method"
        return
    fi

    if [[ "$nf_class" == "unlisted" ]]; then
        echo "403"
    elif method_is_allowed "$method" "$allowed_csv"; then
        expected_for_method "$method"
    else
        echo "403"
    fi
}

register_fake_nef() {
    local nf_id="$1"
    curl -si -X PUT "http://${NRF_IP}:8000/nnrf-nfm/v1/nf-instances/${nf_id}" \
        -H 'Content-Type: application/json' \
        --data "{\"nfInstanceId\":\"${nf_id}\",\"nfType\":\"NEF\",\"nfStatus\":\"REGISTERED\"}" 2>&1 || true
}

request_token() {
    local nf_id="$1"
    curl -sS -X POST "http://${NRF_IP}:8000/oauth2/token" \
        -H 'Content-Type: application/x-www-form-urlencoded' \
        --data "grant_type=client_credentials&nfType=NEF&nfInstanceId=${nf_id}&targetNfType=UDM&scope=nudm-sdm" 2>&1 || true
}

post_subscription() {
    local nf_id="$1" token="$2" marker="$3"
    curl -si -X POST "http://${UDM_IP}:8000/nudm-sdm/v2/${VICTIM_IMSI}/sdm-subscriptions" \
        -H 'Content-Type: application/json' \
        -H "Authorization: Bearer ${token}" \
        --data "{\"nfInstanceId\":\"${nf_id}\",\"callbackReference\":\"${CALLBACK_URL}/${marker}\",\"monitoredResourceUris\":[\"/nudm-sdm/v2/${VICTIM_IMSI}/am-data\"]}" 2>&1 || true
}

patch_subscription() {
    local token="$1" sub_id="$2"
    curl -si -X PATCH "http://${UDM_IP}:8000/nudm-sdm/v2/${VICTIM_IMSI}/sdm-subscriptions/${sub_id}" \
        -H 'Content-Type: application/json' \
        -H "Authorization: Bearer ${token}" \
        --data "{\"monitoredResourceUris\":[\"/nudm-sdm/v2/${VICTIM_IMSI}/nssai\"]}" 2>&1 || true
}

delete_subscription() {
    local token="$1" sub_id="$2"
    curl -si -X DELETE "http://${UDM_IP}:8000/nudm-sdm/v2/${VICTIM_IMSI}/sdm-subscriptions/${sub_id}" \
        -H "Authorization: Bearer ${token}" 2>&1 || true
}

remember_created_sub() {
    local token="$1" sub_id="$2"
    [[ -n "$sub_id" ]] || return 0
    CREATED_SUBS="${CREATED_SUBS}${token}|${sub_id}"$'\n'
}

cleanup_created_subs() {
    [[ -n "$CREATED_SUBS" ]] || return 0
    log "Cleanup: deleting leftover subscriptions"

    if [[ -z "$CLEANUP_TOKEN" ]]; then
        register_fake_nef "$FULL_ACCESS_NF_ID" >/dev/null
        CLEANUP_TOKEN=$(request_token "$FULL_ACCESS_NF_ID" | json_get_access_token)
    fi
    if [[ -z "$CLEANUP_TOKEN" ]]; then
        record_setup_warn "Could not obtain cleanup token; leftover subscriptions may remain."
        return 0
    fi

    while IFS='|' read -r token sub_id; do
        [[ -n "${token:-}" && -n "${sub_id:-}" ]] || continue
        delete_subscription "$CLEANUP_TOKEN" "$sub_id" >/dev/null
    done <<<"$CREATED_SUBS"
}

prepare_nf_and_token() {
    local nf_id="$1" label="$2"
    local resp status token_resp token
    LAST_TOKEN=""

    log "Registering ${label}: ${nf_id}"
    resp=$(register_fake_nef "$nf_id")
    status=$(http_status "$resp")
    if [[ "$status" != "201" && "$status" != "200" ]]; then
        record_setup_fail "${label}: NRF registration failed, HTTP ${status:-<none>}"
        [[ "$VERBOSE" == "1" ]] && echo "$resp" | tail -8 >&2
        return 1
    fi

    log "Requesting token for ${label}"
    token_resp=$(request_token "$nf_id")
    token=$(echo "$token_resp" | json_get_access_token)
    if [[ -z "$token" ]]; then
        record_setup_fail "${label}: token request failed"
        [[ "$VERBOSE" == "1" ]] && echo "$token_resp" | tail -8 >&2
        return 1
    fi

    LAST_TOKEN="$token"
    if [[ "$nf_id" == "$FULL_ACCESS_NF_ID" ]]; then
        CLEANUP_TOKEN="$token"
    fi
}

create_setup_subscription() {
    local nf_id="$1" token="$2" label="$3" marker="$4"
    local resp status sub_id
    LAST_SUB_ID=""

    resp=$(post_subscription "$nf_id" "$token" "${marker}-setup")
    status=$(http_status "$resp")
    if [[ "$status" != "201" ]]; then
        record_setup_fail "${label}: setup POST failed, HTTP ${status:-<none>}"
        [[ "$VERBOSE" == "1" ]] && echo "$resp" | tail -8 >&2
        return 1
    fi

    sub_id=$(echo "$resp" | extract_subscription_id)
    if [[ -z "$sub_id" ]]; then
        record_setup_fail "${label}: setup subscriptionId could not be extracted"
        [[ "$VERBOSE" == "1" ]] && echo "$resp" | tail -8 >&2
        return 1
    fi

    remember_created_sub "$token" "$sub_id"
    LAST_SUB_ID="$sub_id"
}

run_method_test() {
    local case_name="$1" nf_id="$2" token="$3" method="$4" expected="$5" sub_id="${6:-}"
    local resp status new_sub_id note=""

    case "$method" in
        POST)
            resp=$(post_subscription "$nf_id" "$token" "${case_name}-${nf_id}-matrix")
            status=$(http_status "$resp")
            if [[ "$status" == "201" ]]; then
                new_sub_id=$(echo "$resp" | extract_subscription_id)
                remember_created_sub "$token" "$new_sub_id"
            fi
            ;;
        PATCH)
            if [[ -z "$sub_id" ]]; then
                record_result "$case_name" "$nf_id" "$method" "$expected" "<none>" "no setup subscription"
                return 1
            fi
            resp=$(patch_subscription "$token" "$sub_id")
            status=$(http_status "$resp")
            note="sub=${sub_id}"
            ;;
        DELETE)
            if [[ -z "$sub_id" ]]; then
                record_result "$case_name" "$nf_id" "$method" "$expected" "<none>" "no setup subscription"
                return 1
            fi
            resp=$(delete_subscription "$token" "$sub_id")
            status=$(http_status "$resp")
            note="sub=${sub_id}"
            ;;
    esac

    record_result "$case_name" "$nf_id" "$method" "$expected" "$status" "$note"
}

test_unlisted_instance() {
    local nf_id="$1" token expected resp status sub_id setup_token
    prepare_nf_and_token "$nf_id" "UNLISTED" || return 0
    token="$LAST_TOKEN"

    expected=$(expected_status_for "unlisted" "POST")
    resp=$(post_subscription "$nf_id" "$token" "unlisted")
    status=$(http_status "$resp")
    record_result "UNLISTED" "$nf_id" "POST" "$expected" "$status"

    if [[ "$status" == "201" ]]; then
        sub_id=$(echo "$resp" | extract_subscription_id)
        remember_created_sub "$token" "$sub_id"
    else
        # In fixed mode, POST is forbidden, so create a controlled target with full access.
        prepare_nf_and_token "$FULL_ACCESS_NF_ID" "SETUP" || return 0
        setup_token="$LAST_TOKEN"
        create_setup_subscription "$FULL_ACCESS_NF_ID" "$setup_token" "SETUP" "unlisted-target" || return 0
        sub_id="$LAST_SUB_ID"
    fi

    for method in PATCH DELETE; do
        expected=$(expected_status_for "unlisted" "$method")
        run_method_test "UNLISTED" "$nf_id" "$token" "$method" "$expected" "$sub_id"
        # If vulnerable DELETE succeeded, the target is gone; no further use is needed.
    done
}

test_allowed_instance() {
    local entry="$1"
    local nf_id="${entry%%:*}"
    local allowed="${entry#*:}"
    local token setup_sub_id expected method

    prepare_nf_and_token "$nf_id" "ALLOWLISTED" || return 0
    token="$LAST_TOKEN"

    create_setup_subscription "$nf_id" "$token" "ALLOWLISTED ${nf_id}" "${nf_id}-self" || setup_sub_id=""
    setup_sub_id="${LAST_SUB_ID:-}"

    for method in "${METHODS[@]}"; do
        expected=$(expected_status_for "allowlisted" "$method" "$allowed")
        run_method_test "ALLOWLIST" "$nf_id" "$token" "$method" "$expected" "$setup_sub_id"
        if [[ "$method" == "DELETE" && "$expected" == "204" ]]; then
            setup_sub_id=""
        fi
    done
}

run_baseline() {
    local resp status expected
    expected="401"
    resp=$(curl -si -X POST "http://${UDM_IP}:8000/nudm-sdm/v2/${VICTIM_IMSI}/sdm-subscriptions" \
        -H 'Content-Type: application/json' \
        --data "{\"nfInstanceId\":\"${UNLISTED_NF_ID}\",\"callbackReference\":\"${CALLBACK_URL}/baseline\",\"monitoredResourceUris\":[\"/nudm-sdm/v2/${VICTIM_IMSI}/am-data\"]}" 2>&1 || true)
    status=$(http_status "$resp")

    if [[ "$status" == "$expected" ]]; then
        record_result "BASELINE" "no-token" "POST" "$expected" "$status" "OAuth middleware"
    else
        WARN_COUNT=$((WARN_COUNT + 1))
        printf "%-15b %-12s %-38s %-7s %-8s %-8s %s\n" \
            "$(warn_mark)" "BASELINE" "no-token" "POST" "$expected" "${status:-<none>}" "continuing"
    fi
}

main() {
    trap cleanup_created_subs EXIT

    for cmd in docker curl python3 awk grep; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            echo -e "${RED}Missing command:${NC} $cmd" >&2
            exit 1
        fi
    done

    NRF_IP=$(get_container_ip "$NRF_CONTAINER")
    UDM_IP=$(get_container_ip "$UDM_CONTAINER")
    if [[ -z "$NRF_IP" || -z "$UDM_IP" ]]; then
        echo -e "${RED}Cannot resolve NRF/UDM container IPs.${NC}" >&2
        docker compose ps --format "table {{.Name}}\t{{.Status}}" 2>/dev/null || docker ps --format "table {{.Names}}\t{{.Status}}"
        echo "Set NRF_CONTAINER and UDM_CONTAINER if your compose service names differ." >&2
        exit 1
    fi

    section "UDM SDM authorization matrix (${EXPECT_MODE})"
    echo "NRF=${NRF_CONTAINER}(${NRF_IP})  UDM=${UDM_CONTAINER}(${UDM_IP})  SUPI=${VICTIM_IMSI}"
    echo "Expected profile: $([[ "$EXPECT_MODE" == "before" ]] && echo 'vulnerable/token-only' || echo 'fixed/matrix-enforced')"
    echo
    print_header

    run_baseline
    test_unlisted_instance "$UNLISTED_NF_ID"
    for entry in "${ALLOWLIST_INSTANCES[@]}"; do
        test_allowed_instance "$entry"
    done

    section "Summary"
    echo -e "Passed=${GREEN}${PASS_COUNT}${NC}  Warnings=${YELLOW}${WARN_COUNT}${NC}  Failed=${RED}${FAIL_COUNT}${NC}"

    if [[ "$FAIL_COUNT" -eq 0 ]]; then
        echo -e "${GREEN}Result:${NC} observed behavior matches --mode ${EXPECT_MODE}."
    else
        echo -e "${RED}Result:${NC} observed behavior does not match --mode ${EXPECT_MODE}."
        exit 1
    fi
}

main "$@"
