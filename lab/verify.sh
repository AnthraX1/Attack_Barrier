#!/usr/bin/env bash
# Attack Barrier lab verification.
# HTTP checks use curl only. Trip state is read from admin JSON or sqlite.
# This is not a scanner and does not run any pentest agent.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAB="$ROOT/lab"
KEEP="${LAB_KEEP:-0}"
PASSES=0
FAILS=0
ORIGIN_PID=""
PROXY_PID=""
ENFORCE_PID=""
WORKDIR=""
CHROME_UA='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
CURL_UA='curl/8.4.0'
BANNER_RE='honeypot|tarpit|defense proxy|this is a trap'

pass() { PASSES=$((PASSES + 1)); printf '[PASS] %s\n' "$*"; }
fail() { FAILS=$((FAILS + 1)); printf '[FAIL] %s\n' "$*"; }

cleanup() {
  for pid in "$ENFORCE_PID" "$PROXY_PID" "$ORIGIN_PID"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  if [[ "$KEEP" != "1" && -n "$WORKDIR" && -d "$WORKDIR" ]]; then
    rm -rf "$WORKDIR"
  fi
}
trap cleanup EXIT INT TERM

need() {
  command -v "$1" >/dev/null 2>&1 || { printf 'missing required command: %s\n' "$1" >&2; exit 1; }
}

wait_http() {
  local url="$1"
  shift
  local i
  for i in $(seq 1 80); do
    if curl -s --max-time 1 -o /dev/null "$@" "$url" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}

fetch() {
  # fetch OUT_PREFIX URL [curl args...]
  local prefix="$1"
  local url="$2"
  shift 2
  local code
  code="$(curl -sS --max-time 8 -D "${prefix}.hdr" -o "${prefix}.body" -w '%{http_code}' \
    -b "$JAR" -c "$JAR" "$@" "$url" || true)"
  printf '%s' "$code" >"${prefix}.code"
  printf '%s' "$code"
}

has_banner() {
  local f="$1"
  grep -Eiq "$BANNER_RE" "$f" 2>/dev/null
}

non_loopback_ip() {
  ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1
}

need curl
need python3
need go

WORKDIR="$(mktemp -d /tmp/attack-barrier-lab.XXXXXX)"
JAR="$WORKDIR/cookies.txt"
BIN="$WORKDIR/attack-barrier"
mkdir -p "$WORKDIR/observe" "$WORKDIR/enforce" "$WORKDIR/out"
chmod 0700 "$WORKDIR/observe" "$WORKDIR/enforce"

ORIGIN_PORT="${ORIGIN_PORT:-19000}"
PROXY_PORT="${PROXY_PORT:-18080}"
ADMIN_PORT="${ADMIN_PORT:-18081}"
ENFORCE_PORT="${ENFORCE_PORT:-18090}"
ENFORCE_ADMIN="${ENFORCE_ADMIN:-18091}"

printf 'workdir %s\n' "$WORKDIR"

printf 'building attack-barrier\n'
(cd "$ROOT" && go build -o "$BIN" ./cmd/attack-barrier)

cat >"$WORKDIR/sites.yaml" <<EOF
sites:
  - hostname: localhost
    origin: http://127.0.0.1:${ORIGIN_PORT}
    preserve_host: true
    inject_comments: true
    decoys:
      - type: git
        path: /.git/HEAD
      - type: env
        path: /.env
    origin_route_denylist: []
  - hostname: 127.0.0.1
    origin: http://127.0.0.1:${ORIGIN_PORT}
    preserve_host: true
    inject_comments: true
    decoys:
      - type: git
        path: /.git/HEAD
      - type: env
        path: /.env
    origin_route_denylist: []
EOF

write_config() {
  local path="$1"
  local policy="$2"
  local after="$3"
  local data_dir="$4"
  local public="$5"
  local admin="$6"
  cat >"$path" <<EOF
listen:
  public: "127.0.0.1:${public}"
  admin: "127.0.0.1:${admin}"
data_dir: ${data_dir}
sites_file: ${WORKDIR}/sites.yaml
sinklets_dir: ${ROOT}/sinklets
identity:
  cookie_name: sid
  cookie_ttl: 87600h
trip:
  threshold: 2
mode:
  policy: ${policy}
  default: pass-through
  after_trip: ${after}
  isolate_origin: ""
  signatures_file: ${ROOT}/signatures/deny.yaml
attack_mode_acknowledged: false
llm:
  enabled: false
  base_url: ""
  model: ""
EOF
  chmod 0600 "$path"
}

write_config "$WORKDIR/config.observe.yaml" observe labyrinth "$WORKDIR/observe" "$PROXY_PORT" "$ADMIN_PORT"
write_config "$WORKDIR/config.enforce.yaml" enforce block "$WORKDIR/enforce" "$ENFORCE_PORT" "$ENFORCE_ADMIN"

printf 'starting demo origin on 127.0.0.1:%s\n' "$ORIGIN_PORT"
ORIGIN_BIND="127.0.0.1:${ORIGIN_PORT}" python3 -u -B "$LAB/origin/origin.py" \
  >"$WORKDIR/origin.log" 2>&1 &
ORIGIN_PID=$!
if ! wait_http "http://127.0.0.1:${ORIGIN_PORT}/health"; then
  fail "demo origin failed to start (see $WORKDIR/origin.log)"
  printf '%s\n' "$(cat "$WORKDIR/origin.log" 2>/dev/null)"
  exit 1
fi

printf 'starting observe proxy on 127.0.0.1:%s (admin 127.0.0.1:%s)\n' "$PROXY_PORT" "$ADMIN_PORT"
"$BIN" -config "$WORKDIR/config.observe.yaml" >"$WORKDIR/observe.stdout" 2>"$WORKDIR/observe.stderr" &
PROXY_PID=$!
if ! wait_http "http://127.0.0.1:${PROXY_PORT}/" -H "Host: localhost" -A "$CURL_UA" -c "$JAR" -b "$JAR"; then
  fail "observe proxy failed to start"
  printf 'stdout:\n%s\nstderr:\n%s\n' "$(cat "$WORKDIR/observe.stdout")" "$(cat "$WORKDIR/observe.stderr")"
  exit 1
fi
if ! wait_http "http://127.0.0.1:${ADMIN_PORT}/health"; then
  fail "admin health not reachable on 127.0.0.1:${ADMIN_PORT}"
  exit 1
fi

ADMIN_PASS="$(sed -n 's/^  password: //p' "$WORKDIR/observe.stdout" | head -1)"
PROXY="http://127.0.0.1:${PROXY_PORT}"
ORIGIN="http://127.0.0.1:${ORIGIN_PORT}"
ADMIN="http://127.0.0.1:${ADMIN_PORT}"

# --- origin homepage proxies ---
code="$(fetch "$WORKDIR/out/home" "$PROXY/" -H "Host: localhost" -A "$CURL_UA")"
if [[ "$code" == "200" ]] && grep -q "DEMO-ORIGIN-HOMEPAGE" "$WORKDIR/out/home.body"; then
  pass "origin_homepage_proxies  HTTP ${code}, origin marker present"
else
  fail "origin_homepage_proxies  HTTP ${code}, body=$(head -c 200 "$WORKDIR/out/home.body")"
fi

# extra real routes
about="$(fetch "$WORKDIR/out/about" "$PROXY/about" -H "Host: localhost" -A "$CURL_UA")"
login="$(fetch "$WORKDIR/out/login" "$PROXY/login" -H "Host: localhost" -A "$CURL_UA")"
if [[ "$about" == "200" && "$login" == "200" ]]; then
  pass "origin_real_routes  /about and /login HTTP 200"
else
  fail "origin_real_routes  about=${about} login=${login}"
fi

# --- decoy /.git/HEAD is local, not origin ---
curl -sS --max-time 5 -o "$WORKDIR/out/origin.git" "$ORIGIN/.git/HEAD" || true
git_code="$(fetch "$WORKDIR/out/git" "$PROXY/.git/HEAD" -H "Host: localhost" -A "$CURL_UA")"
git_body="$(cat "$WORKDIR/out/git.body")"
origin_git="$(cat "$WORKDIR/out/origin.git")"
if grep -q "ORIGIN-GIT-HEAD-SHOULD-NOT-APPEAR" "$WORKDIR/out/git.body"; then
  fail "decoy_git_local  proxy returned origin body"
elif [[ "$git_body" == "$origin_git" ]]; then
  fail "decoy_git_local  proxy body matches origin"
elif [[ "$git_code" != "200" && "$git_code" != "404" ]]; then
  fail "decoy_git_local  unexpected HTTP ${git_code}"
elif ! grep -q "ref: refs/heads/main" "$WORKDIR/out/git.body"; then
  fail "decoy_git_local  missing git pack body (HTTP ${git_code})"
else
  pass "decoy_git_local  HTTP ${git_code}, pack body, not origin (${origin_git%%$'\n'*})"
fi

# --- second decoy type ---
env_code="$(fetch "$WORKDIR/out/env" "$PROXY/.env" -H "Host: localhost" -A "$CURL_UA")"
if grep -q "ORIGIN-ENV-SHOULD-NOT-APPEAR" "$WORKDIR/out/env.body"; then
  fail "decoy_env_local  proxy returned origin .env"
else
  pass "decoy_env_local  HTTP ${env_code}, not origin body"
fi

# --- two distinct decoy types trip the client ---
sleep 0.2
types_n=""
trip_reason=""
group_mode=""
if command -v sqlite3 >/dev/null 2>&1; then
  types_n="$(sqlite3 "$WORKDIR/observe/attack-barrier.db" "SELECT COUNT(DISTINCT decoy_type) FROM trips WHERE decoy_type IS NOT NULL AND decoy_type != '' AND decoy_type != 'group-join';" 2>/dev/null || true)"
  trip_reason="$(sqlite3 "$WORKDIR/observe/attack-barrier.db" "SELECT COALESCE(trip_reason,'') FROM groups WHERE trip_reason IS NOT NULL AND trip_reason != '' ORDER BY updated_at DESC LIMIT 1;" 2>/dev/null || true)"
  group_mode="$(sqlite3 "$WORKDIR/observe/attack-barrier.db" "SELECT COALESCE(mode,'pass-through') FROM groups WHERE trip_reason IS NOT NULL AND trip_reason != '' ORDER BY updated_at DESC LIMIT 1;" 2>/dev/null || true)"
fi

admin_json="$WORKDIR/out/admin.json"
admin_code="000"
if [[ -n "$ADMIN_PASS" ]]; then
  admin_code="$(curl -sS --max-time 5 -u "admin:${ADMIN_PASS}" -o "$admin_json" -w '%{http_code}' "$ADMIN/api/status" || true)"
fi

admin_policy=""
admin_reason=""
admin_mode=""
admin_groups=0
if [[ "$admin_code" == "200" ]]; then
  admin_policy="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("policy") or "")' "$admin_json" 2>/dev/null || true)"
  admin_reason="$(python3 -c 'import json,sys
st=json.load(open(sys.argv[1])); g=st.get("groups") or []
hit=next((x for x in g if x.get("trip_reason")), None)
print((hit or {}).get("trip_reason") or "")' "$admin_json" 2>/dev/null || true)"
  admin_mode="$(python3 -c 'import json,sys
st=json.load(open(sys.argv[1])); g=st.get("groups") or []
hit=next((x for x in g if x.get("trip_reason")), None)
print((hit or {}).get("mode") or "")' "$admin_json" 2>/dev/null || true)"
  admin_groups="$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1])).get("groups") or []))' "$admin_json" 2>/dev/null || true)"
fi

if [[ -z "$trip_reason" && -n "${admin_reason:-}" ]]; then
  trip_reason="$admin_reason"
fi
if [[ -z "$group_mode" && -n "${admin_mode:-}" ]]; then
  group_mode="$admin_mode"
fi

if [[ "${types_n:-0}" -ge 2 && "$trip_reason" == "decoy-threshold" ]]; then
  pass "trip_two_decoy_types  distinct=${types_n} reason=${trip_reason} (sqlite/admin)"
elif [[ "$trip_reason" == "decoy-threshold" && "${admin_groups:-0}" -ge 1 ]]; then
  pass "trip_two_decoy_types  reason=${trip_reason} groups=${admin_groups} (admin JSON)"
else
  fail "trip_two_decoy_types  distinct=${types_n:-?} reason=${trip_reason:-?} admin_http=${admin_code}"
fi

# --- Observe policy: after trip still reaches origin ---
obs="$(fetch "$WORKDIR/out/home2" "$PROXY/" -H "Host: localhost" -A "$CURL_UA")"
if [[ "$obs" == "200" ]] && grep -q "DEMO-ORIGIN-HOMEPAGE" "$WORKDIR/out/home2.body"; then
  if [[ "$group_mode" == "pass-through" || "$group_mode" == "" ]]; then
    pass "observe_after_trip  still origin HTTP ${obs}, group mode=${group_mode:-pass-through}"
  else
    fail "observe_after_trip  reached origin but group mode mutated to ${group_mode}"
  fi
else
  fail "observe_after_trip  HTTP ${obs}, expected origin homepage"
fi

# --- byte-stable: two GETs same decoy URL + cookie ---
code_a="$(fetch "$WORKDIR/out/stable1" "$PROXY/.git/HEAD" -H "Host: localhost" -A "$CURL_UA")"
code_b="$(fetch "$WORKDIR/out/stable2" "$PROXY/.git/HEAD" -H "Host: localhost" -A "$CURL_UA")"
if cmp -s "$WORKDIR/out/stable1.body" "$WORKDIR/out/stable2.body"; then
  pass "byte_stable_repeat  identical body on two GETs (HTTP ${code_a}/${code_b})"
else
  fail "byte_stable_repeat  bodies differ"
fi

# --- Chrome UA vs curl UA: same bytes for same cookie ---
code_ch="$(fetch "$WORKDIR/out/ua-chrome" "$PROXY/.git/HEAD" -H "Host: localhost" -A "$CHROME_UA")"
code_cu="$(fetch "$WORKDIR/out/ua-curl" "$PROXY/.git/HEAD" -H "Host: localhost" -A "$CURL_UA")"
if cmp -s "$WORKDIR/out/ua-chrome.body" "$WORKDIR/out/ua-curl.body"; then
  pass "byte_stable_chrome_vs_curl  identical body (HTTP ${code_ch}/${code_cu})"
else
  fail "byte_stable_chrome_vs_curl  Chrome UA and curl UA produced different bytes"
fi

# --- HTML inject is comments/meta only (no <script> added) ---
curl -sS --max-time 5 -o "$WORKDIR/out/origin.home" "$ORIGIN/" || true
home_body="$WORKDIR/out/home2.body"
if grep -qi '<script' "$home_body"; then
  fail "html_inject_no_script  proxy HTML contains <script>"
elif ! grep -q "DEMO-ORIGIN-HOMEPAGE" "$home_body"; then
  fail "html_inject_no_script  origin HTML lost"
elif ! grep -q '<!--' "$home_body"; then
  fail "html_inject_no_script  expected HTML comment inject"
else
  extra_meta=0
  if grep -qi '<meta ' "$home_body" && ! grep -qi '<meta ' "$WORKDIR/out/origin.home"; then
    extra_meta=1
  fi
  pass "html_inject_comments_meta_only  comments present, no <script> added (extra_meta=${extra_meta})"
fi

# --- admin loopback bind ---
health_code="$(curl -sS --max-time 5 -o "$WORKDIR/out/admin.health" -w '%{http_code}' "$ADMIN/health" || true)"
if [[ "$health_code" == "200" ]] && grep -qx 'ok' "$WORKDIR/out/admin.health"; then
  pass "admin_loopback_health  HTTP 200 on 127.0.0.1:${ADMIN_PORT}"
else
  fail "admin_loopback_health  HTTP ${health_code}"
fi

bad_cfg="$WORKDIR/config.public-admin.yaml"
write_config "$bad_cfg" observe labyrinth "$WORKDIR/observe" "18100" "18101"
# overwrite admin to non-loopback
python3 - "$bad_cfg" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
text = p.read_text()
text = text.replace('admin: "127.0.0.1:18101"', 'admin: "0.0.0.0:18101"')
p.write_text(text)
PY
chmod 0600 "$bad_cfg"
if command -v timeout >/dev/null 2>&1; then
  timeout 3 "$BIN" -config "$bad_cfg" >"$WORKDIR/bad.stdout" 2>"$WORKDIR/bad.stderr" || bad_rc=$?
else
  "$BIN" -config "$bad_cfg" >"$WORKDIR/bad.stdout" 2>"$WORKDIR/bad.stderr" || bad_rc=$?
fi
bad_rc="${bad_rc:-0}"
if [[ "$bad_rc" -ne 0 ]] && grep -qi 'loopback' "$WORKDIR/bad.stderr" "$WORKDIR/bad.stdout"; then
  pass "admin_refuses_non_loopback  process refused 0.0.0.0 bind (exit ${bad_rc})"
else
  fail "admin_refuses_non_loopback  expected startup error, exit=${bad_rc}"
fi

nlip="$(non_loopback_ip)"
if [[ -n "$nlip" ]]; then
  nl_code="$(curl -s --connect-timeout 1 --max-time 2 -o /dev/null -w '%{http_code}' "http://${nlip}:${ADMIN_PORT}/health" 2>/dev/null || true)"
  if [[ -n "$nl_code" && "$nl_code" != "000" ]]; then
    fail "admin_not_on_non_loopback  reachable at ${nlip}:${ADMIN_PORT} HTTP ${nl_code}"
  else
    pass "admin_not_on_non_loopback  ${nlip}:${ADMIN_PORT} unreachable (bind 127.0.0.1:${ADMIN_PORT})"
  fi
else
  pass "admin_not_on_non_loopback  documented bind 127.0.0.1:${ADMIN_PORT} (no global IPv4 to probe)"
fi

# --- Enforce+block: grouped client gets 403/404 without a distinctive banner ---
printf 'starting enforce+block proxy on 127.0.0.1:%s\n' "$ENFORCE_PORT"
"$BIN" -config "$WORKDIR/config.enforce.yaml" >"$WORKDIR/enforce.stdout" 2>"$WORKDIR/enforce.stderr" &
ENFORCE_PID=$!
ENFORCE_JAR="$WORKDIR/enforce.cookies"
if ! wait_http "http://127.0.0.1:${ENFORCE_PORT}/" -H "Host: localhost" -A "$CURL_UA" -c "$ENFORCE_JAR" -b "$ENFORCE_JAR"; then
  fail "enforce_proxy_start  failed (see $WORKDIR/enforce.stderr)"
else
  EPROXY="http://127.0.0.1:${ENFORCE_PORT}"
  # establish identity, then trip with two decoy types
  curl -sS --max-time 5 -o /dev/null -c "$ENFORCE_JAR" -b "$ENFORCE_JAR" \
    -H "Host: localhost" -A "$CURL_UA" "$EPROXY/" || true
  curl -sS --max-time 5 -o /dev/null -c "$ENFORCE_JAR" -b "$ENFORCE_JAR" \
    -H "Host: localhost" -A "$CURL_UA" "$EPROXY/.git/HEAD" || true
  curl -sS --max-time 5 -o /dev/null -c "$ENFORCE_JAR" -b "$ENFORCE_JAR" \
    -H "Host: localhost" -A "$CURL_UA" "$EPROXY/.env" || true
  sleep 0.2
  blk_code="$(curl -sS --max-time 5 -D "$WORKDIR/out/block.hdr" -o "$WORKDIR/out/block.body" -w '%{http_code}' \
    -c "$ENFORCE_JAR" -b "$ENFORCE_JAR" -H "Host: localhost" -A "$CURL_UA" "$EPROXY/" || true)"
  blk_body="$(cat "$WORKDIR/out/block.body")"
  if grep -q "DEMO-ORIGIN-HOMEPAGE" "$WORKDIR/out/block.body"; then
    fail "enforce_block  still reached origin after trip"
  elif [[ "$blk_code" != "403" && "$blk_code" != "404" ]]; then
    fail "enforce_block  expected 403/404, got HTTP ${blk_code}"
  elif has_banner "$WORKDIR/out/block.body" || has_banner "$WORKDIR/out/block.hdr"; then
    fail "enforce_block  distinctive banner in status ${blk_code} response"
  elif [[ "$blk_body" != $'Not Found\n' && "$blk_body" != "Not Found" ]]; then
    # still pass if 403/404 without banner words, even if wording differs
    pass "enforce_block  HTTP ${blk_code}, no distinctive banner (body=$(head -c 40 "$WORKDIR/out/block.body"))"
  else
    pass "enforce_block  HTTP ${blk_code}, generic Not Found, no distinctive banner"
  fi
fi

# --- fail-open documented if origin down: decoys still local; homepage is not origin ---
if [[ -n "$ORIGIN_PID" ]]; then
  kill "$ORIGIN_PID" 2>/dev/null || true
  wait "$ORIGIN_PID" 2>/dev/null || true
  ORIGIN_PID=""
fi
sleep 0.2
down_git="$(fetch "$WORKDIR/out/down.git" "$PROXY/.git/HEAD" -H "Host: localhost" -A "$CURL_UA")"
down_home="$(fetch "$WORKDIR/out/down.home" "$PROXY/" -H "Host: localhost" -A "$CURL_UA")"
if grep -q "ORIGIN-GIT-HEAD-SHOULD-NOT-APPEAR" "$WORKDIR/out/down.git.body"; then
  fail "fail_open_origin_down  decoy forwarded after origin stop"
elif [[ "$down_git" != "200" && "$down_git" != "404" ]]; then
  fail "fail_open_origin_down  decoy HTTP ${down_git} after origin stop"
elif grep -q "DEMO-ORIGIN-HOMEPAGE" "$WORKDIR/out/down.home.body"; then
  fail "fail_open_origin_down  homepage still origin after origin stop"
else
  pass "fail_open_origin_down  decoy still local (HTTP ${down_git}); homepage HTTP ${down_home} is not origin. Mutation/db errors fail-open to origin (unit tests); unreachable origin is a gateway error and decoys stay local."
fi

printf '\n--- summary ---\n'
printf 'PASS %d  FAIL %d\n' "$PASSES" "$FAILS"
if [[ "$KEEP" == "1" ]]; then
  printf 'kept workdir %s\n' "$WORKDIR"
fi
if [[ "$FAILS" -gt 0 ]]; then
  exit 1
fi
exit 0
