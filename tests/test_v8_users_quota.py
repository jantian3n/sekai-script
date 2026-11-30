"""Tests for v8 Xray multi-user, bidirectional monthly traffic quota, and bug fixes."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "sekai.sh"

PRELUDE = r'''
set -Eeuo pipefail
source "$1" help >/dev/null
SEKAI_DIR="$2/runtime"
SEKAI_BACKUPS="$SEKAI_DIR/backups"
SEKAI_STAGING="$SEKAI_DIR/staging"
SEKAI_STATE="$SEKAI_DIR/xray-state.json"
SEKAI_LINKS="$SEKAI_DIR/xray-links.txt"
XRAY_USERS_FILE="$SEKAI_DIR/xray-users.json"
XRAY_USERS_LOCK="$SEKAI_DIR/.xray-users.lock"
XRAY_CONFIG_DIR="$2/xray"
XRAY_CONFIG="$XRAY_CONFIG_DIR/config.json"
XRAY_CERT_DIR="$XRAY_CONFIG_DIR/cert"
XRAY_CERT="$XRAY_CERT_DIR/cert.pem"
XRAY_KEY="$XRAY_CERT_DIR/key.pem"
NAIVE_CONFIG_DIR="$2/naive"
NAIVE_CONFIG="$NAIVE_CONFIG_DIR/Caddyfile"
NAIVE_CERT_DIR="$NAIVE_CONFIG_DIR/cert"
NAIVE_CERT="$NAIVE_CERT_DIR/cert.pem"
NAIVE_KEY="$NAIVE_CERT_DIR/key.pem"
NAIVE_SITE_ROOT="$2/naive/site"
NAIVE_UNIT="$2/naive/unit"
NAIVE_DATA_DIR="$2/naive/data"
NAIVE_CLIENT_CONFIG="$SEKAI_DIR/naive-client.json"
EVENTS="$2/events"
: >"$EVENTS"
systemctl() { printf 'systemctl %s\n' "$*" >>"$EVENTS"; [[ "$1" != is-active ]]; }
journalctl() { printf 'journalctl %s\n' "$*" >>"$EVENTS"; }
fix_runtime_permissions() { :; }
fix_naive_runtime_permissions() { :; }
ensure_directories
'''


class V8UsersQuotaTests(unittest.TestCase):
    def shell(self, code, success=True):
        with tempfile.TemporaryDirectory(prefix="sekai.self-test.", dir="/tmp") as folder:
            result = subprocess.run(
                ["bash", "-c", PRELUDE + code, "_", str(SCRIPT), folder],
                text=True,
                capture_output=True,
                stdin=subprocess.DEVNULL,
                env={**os.environ, "SEKAI_TEST_MODE": "1"},
            )
        if success:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def test_add_user_quota_kick_and_cycle_auto_restore_without_xray_restart(self):
        result = self.shell(r'''
owner_uuid="11111111-1111-4111-8111-111111111111"
friend_uuid="22222222-2222-4222-8222-222222222222"
set_service_context xray
render_reality_raw_config "$XRAY_CONFIG" "$owner_uuid" 8443 "www.example.com:443" "www.example.com" "privkey" "0123456789abcdef"
PRIMARY_LINK="$(build_reality_raw_link "$owner_uuid" 203.0.113.10 8443 www.example.com pubkey 0123456789abcdef)"
SECONDARY_LINK=""
save_links
save_state "$PROFILE_REALITY_RAW" 8443 "$owner_uuid"
ensure_xray_users_file "$owner_uuid"

# Mock running Xray + gRPC API calls (assert .json suffix on all Xray config/payload files)
SEKAI_TEST_XRAY_ACTIVE=1
new_uuid() { printf '%s\n' "$friend_uuid"; }
xray() {
  printf 'xray %s\n' "$*" >>"$EVENTS"
  if [[ "$1" == "run" && "$2" == "-test" && "$3" == "-config" ]]; then
    [[ "$4" == *.json ]] || { echo "missing .json suffix: $4" >&2; return 1; }
  fi
  return 0
}
xray_api_add_user() { printf 'api-add %s %s\n' "$1" "$2" >>"$EVENTS"; return 0; }
xray_api_remove_user() { printf 'api-rm %s\n' "$1" >>"$EVENTS"; return 0; }

# 1. Add friend with 1 GB monthly quota
xray_user_add alice 1 >"$2/add.out"
grep -q "vless://${friend_uuid}@203.0.113.10:8443" "$2/add.out"
grep -q -- "-alice" "$2/add.out"
grep -q "api-add alice ${friend_uuid}" "$EVENTS"
! grep -q "systemctl restart xray" "$EVENTS"
jq -e '.inbounds[0].settings.clients | length == 2' "$XRAY_CONFIG" >/dev/null
jq -e '.inbounds[0].settings.clients[] | select(.email == "alice") | .flow == "xtls-rprx-vision"' "$XRAY_CONFIG" >/dev/null

# Force cycleKey to 2026-11 for deterministic sync tests
jq '.cycleKey = "2026-11" | .resetDay = 1' "$XRAY_USERS_FILE" >"$2/u.tmp" && mv "$2/u.tmp" "$XRAY_USERS_FILE"

# 2. First sync: 400 MB up + 300 MB down = 700 MB (< 1 GB) -> still active
SEKAI_TEST_STATS_JSON='{"stat":[
  {"name":"user>>>alice>>>traffic>>>uplink","value":419430400},
  {"name":"user>>>alice>>>traffic>>>downlink","value":314572800},
  {"name":"user>>>owner>>>traffic>>>downlink","value":5368709120}
]}'
sync_xray_user_quota 2026-11-10
jq -e '.users[] | select(.name == "alice") | .usedBytes == 734003200 and .quotaExceeded == false' "$XRAY_USERS_FILE" >/dev/null
jq -e '.users[] | select(.name == "owner") | .usedBytes == 5368709120 and .quotaExceeded == false' "$XRAY_USERS_FILE" >/dev/null
! grep -q "api-rm alice" "$EVENTS"

# 3. Second sync: +200 MB up + 200 MB down -> 1100 MB (>= 1 GB) -> kicked immediately without restart
SEKAI_TEST_STATS_JSON='{"stat":[
  {"name":"user>>>alice>>>traffic>>>uplink","value":209715200},
  {"name":"user>>>alice>>>traffic>>>downlink","value":209715200}
]}'
sync_xray_user_quota 2026-11-20
jq -e '.users[] | select(.name == "alice") | .quotaExceeded == true' "$XRAY_USERS_FILE" >/dev/null
jq -e '.inbounds[0].settings.clients | length == 1 and .[0].email == "owner"' "$XRAY_CONFIG" >/dev/null
grep -q "api-rm alice" "$EVENTS"
! grep -q "systemctl restart xray" "$EVENTS"

# 4. Next billing cycle (2026-12-01): resets usage and auto-restores alice without restart
SEKAI_TEST_STATS_JSON='{}'
sync_xray_user_quota 2026-12-01
jq -e '.cycleKey == "2026-12"' "$XRAY_USERS_FILE" >/dev/null
jq -e '.users[] | select(.name == "alice") | .usedBytes == 0 and .quotaExceeded == false' "$XRAY_USERS_FILE" >/dev/null
jq -e '.inbounds[0].settings.clients | length == 2' "$XRAY_CONFIG" >/dev/null
[[ "$(grep -c "api-add alice ${friend_uuid}" "$EVENTS")" == "2" ]]
! grep -q "systemctl restart xray" "$EVENTS"
''')
        self.assertEqual(result.returncode, 0)

    def test_custom_quota_day_and_quota_adjust_and_toggle_and_del(self):
        self.shell(r'''
owner_uuid="11111111-1111-4111-8111-111111111111"
bob_uuid="33333333-3333-4333-8333-333333333333"
set_service_context xray
render_reality_xhttp_config "$XRAY_CONFIG" "$owner_uuid" 8443 "www.example.com:443" "www.example.com" "privkey" "0123456789abcdef" /test auto
PRIMARY_LINK="$(build_reality_xhttp_link "$owner_uuid" 203.0.113.10 8443 www.example.com pubkey 0123456789abcdef /test auto)"
save_links
save_state "$PROFILE_REALITY_XHTTP" 8443 "$owner_uuid"
ensure_xray_users_file "$owner_uuid"

SEKAI_TEST_XRAY_ACTIVE=1
new_uuid() { printf '%s\n' "$bob_uuid"; }
xray() { return 0; }
xray_api_add_user() { printf 'api-add %s\n' "$1" >>"$EVENTS"; return 0; }
xray_api_remove_user() { printf 'api-rm %s\n' "$1" >>"$EVENTS"; return 0; }

xray_user_add bob 1 >/dev/null
jq -e '.inbounds[0].settings.clients[] | select(.email == "bob") | has("flow") | not' "$XRAY_CONFIG" >/dev/null

# Set billing day to 15
do_quota_day 15 >/dev/null
jq -e '.resetDay == 15' "$XRAY_USERS_FILE" >/dev/null

# Simulate bob over 1 GB
jq '.cycleKey = "2026-10" | .users |= map(if .name == "bob" then . + {usedBytes: 1500000000, quotaExceeded: true} else . end)' "$XRAY_USERS_FILE" >"$2/u.tmp" && mv "$2/u.tmp" "$XRAY_USERS_FILE"
sync_xray_config_clients_from_users

# Raising bob's quota to 2 GB immediately restores bob
SEKAI_TEST_STATS_JSON='{}'
xray_user_set_quota bob 2 >/dev/null
jq -e '.users[] | select(.name == "bob") | .quotaExceeded == false' "$XRAY_USERS_FILE" >/dev/null
jq -e '.inbounds[0].settings.clients | length == 2' "$XRAY_CONFIG" >/dev/null

# Manual disable / enable
xray_user_toggle disable bob >/dev/null
jq -e '.inbounds[0].settings.clients | length == 1' "$XRAY_CONFIG" >/dev/null
xray_user_toggle enable bob >/dev/null
jq -e '.inbounds[0].settings.clients | length == 2' "$XRAY_CONFIG" >/dev/null

# Cannot delete primary owner account even when bob exists
if (xray_user_del owner); then exit 9; fi

# Table rendering with progress bar works cleanly
show_xray_users >"$2/table.out"
grep -q 'owner' "$2/table.out"
grep -q 'bob' "$2/table.out"

# Delete bob succeeds, and deleting last user (owner) is rejected
xray_user_del bob >/dev/null
jq -e '.users | length == 1' "$XRAY_USERS_FILE" >/dev/null
if (xray_user_del owner); then exit 9; fi
''')

    def test_v7_legacy_xray_config_auto_upgrades_for_quota(self):
        self.shell(r'''
owner_uuid="11111111-1111-4111-8111-111111111111"
set_service_context xray
# Simulate a v7 config without stats/api/policy/email
jq -n --arg id "$owner_uuid" '{
  log: {loglevel: "warning"},
  inbounds: [{tag: "vless-reality-raw", listen: "::", port: 8443, protocol: "vless", settings: {clients: [{id: $id, flow: "xtls-rprx-vision"}], decryption: "none"}}],
  outbounds: [{tag: "direct", protocol: "freedom"}]
}' >"$XRAY_CONFIG"
save_state "$PROFILE_REALITY_RAW" 8443 "$owner_uuid"
SEKAI_TEST_XRAY_ACTIVE=0
xray() { return 0; }

ensure_xray_quota_ready
jq -e '.stats == {} and .api.listen == "127.0.0.1:10085" and .inbounds[0].settings.clients[0].email == "owner" and .inbounds[0].settings.clients[0].level == 0' "$XRAY_CONFIG" >/dev/null
jq -e '.users[0].name == "owner" and .users[0].uuid == "'"$owner_uuid"'" and .users[0].quotaBytes == 0' "$XRAY_USERS_FILE" >/dev/null
''')

    def test_v8_bugfixes_restart_budget_cf_h3_strip_and_filtered_links(self):
        self.shell(r'''
# 1. do_restart naive passes budget=30
set_service_context naive
save_state "$PROFILE_NAIVE" 443 "" example.com sekai
PRIMARY_LINK="https://sekai:pass@example.com:443"
SECONDARY_LINK=""
save_links
wait_for_managed_listener() { printf 'wait %s %s %s\n' "$1" "$2" "$3" >>"$EVENTS"; return 0; }
do_restart naive >/dev/null
grep -qx 'wait caddy-naive 443 30' "$EVENTS"

# 2. show_links filters by service
set_service_context xray
save_state "$PROFILE_CF" 443 "11111111-1111-4111-8111-111111111111" example.com
PRIMARY_LINK="$(build_cf_link 11111111-1111-4111-8111-111111111111 example.com 443 example.com /path packet-up 'h2,http/1.1' 'Sekai-CF-XHTTP')"
SECONDARY_LINK="$(build_cf_link 11111111-1111-4111-8111-111111111111 example.com 443 example.com /path packet-up h3 'Sekai-CF-XHTTP-H3')"
save_links
show_links naive >"$2/naive-only.out"
grep -q 'https://sekai:pass@example.com:443' "$2/naive-only.out"
! grep -q 'vless://' "$2/naive-only.out"

# 3. CF XHTTP port change from 443 -> 8443 removes H3 secondary link
render_cf_config "$XRAY_CONFIG" "11111111-1111-4111-8111-111111111111" 443 example.com /path packet-up
prompt_with_validator() { PROMPT_RESULT=8443; }
ensure_port_available_for_service() { :; }
xray() { return 0; }
restart_xray() { return 0; }
wait_for_xray_listener() { return 0; }
open_firewall() { :; }
modify_profile_port "$PROFILE_CF" >/dev/null
grep -q ':8443?' "$SEKAI_LINKS"
! grep -q 'alpn=h3' "$SEKAI_LINKS"
''')


    def test_failed_xray_test_does_not_commit_user_or_print_success(self):
        self.shell(r'''
owner_uuid="11111111-1111-4111-8111-111111111111"
set_service_context xray
render_reality_raw_config "$XRAY_CONFIG" "$owner_uuid" 8443 "www.example.com:443" "www.example.com" "privkey" "0123456789abcdef"
save_state "$PROFILE_REALITY_RAW" 8443 "$owner_uuid"
ensure_xray_users_file "$owner_uuid"
new_uuid() { printf '44444444-4444-4444-8444-444444444444\n'; }
xray() { return 1; }
run_menu_action xray_user_add baduser 10 >"$2/out.txt" 2>&1
(( MENU_ACTION_RC != 0 ))
! grep -q '已添加用户' "$2/out.txt"
jq -e '.users | length == 1 and .[0].name == "owner"' "$XRAY_USERS_FILE" >/dev/null
''')


    def test_xray_api_adu_includes_port_decryption_and_detects_zero_added(self):
        self.shell(r'''
owner_uuid="11111111-1111-4111-8111-111111111111"
friend_uuid="55555555-5555-4555-8555-555555555555"
set_service_context xray
render_reality_raw_config "$XRAY_CONFIG" "$owner_uuid" 8443 "www.example.com:443" "www.example.com" "privkey" "0123456789abcdef"
save_state "$PROFILE_REALITY_RAW" 8443 "$owner_uuid"

# 1. adu payload must include port, decryption=none, .json suffix, and return 0 only when Added >= 1
xray() {
  if [[ "$1" == "api" && "$2" == "adu" ]]; then
    local payload="$4"
    [[ "$payload" == *.json ]] || return 2
    jq -e '.inbounds[0].port == 8443 and .inbounds[0].settings.decryption == "none" and .inbounds[0].settings.clients[0].email == "alice"' "$payload" >/dev/null || return 3
    echo "Added 1 user(s) in total."
    return 0
  elif [[ "$1" == "api" && "$2" == "rmu" ]]; then
    echo "Removed 0 user(s) in total."
    return 0
  fi
}
xray_api_add_user alice "$friend_uuid"
if xray_api_remove_user alice; then exit 9; fi

# 2. If adu exits 0 with "Added 0 user(s) in total.", xray_api_add_user must fail so caller restarts Xray
xray() {
  echo "failed to build config: simulated"
  echo "Added 0 user(s) in total."
  return 0
}
if xray_api_add_user alice "$friend_uuid"; then exit 9; fi
''')

    def test_naive_share_links_v2rayn_shadowrocket_client_json_and_port_rewrite(self):
        self.shell(r'''
set_service_context naive
PRIMARY_LINK="$(build_naive_link sekai mypass123 example.com 443)"
SECONDARY_LINK="$(build_naive_shadowrocket_link sekai mypass123 example.com 443)"
[[ "$PRIMARY_LINK" == "naive+https://sekai:mypass123@example.com:443?security=tls&sni=example.com&padding=true#Sekai-Naive" ]]
[[ "$SECONDARY_LINK" == http2://*"?peer=example.com&padding=1#Sekai-Naive" ]]

# Verify Shadowrocket Base64 payload decodes to user:pass@host:port
sr_b64="${SECONDARY_LINK#http2://}"
sr_b64="${sr_b64%%\?*}"
sr_decoded="$(printf '%s' "$sr_b64" | tr '_-' '/+' | base64 -d)"
[[ "$sr_decoded" == "sekai:mypass123@example.com:443" ]]

# Official CLI naive-client.json keeps plain https:// without query/fragment
save_naive_client_config
jq -e '.proxy == "https://sekai:mypass123@example.com:443"' "$NAIVE_CLIENT_CONFIG" >/dev/null
save_links
save_state "$PROFILE_NAIVE" 443 "" example.com sekai

# show_links naive displays both v2rayN and Shadowrocket labels
show_links naive >"$2/naive-links.out"
grep -q 'v2rayN' "$2/naive-links.out"
grep -q 'Shadowrocket' "$2/naive-links.out"
grep -qF "$PRIMARY_LINK" "$2/naive-links.out"
grep -qF "$SECONDARY_LINK" "$2/naive-links.out"

# Port rewrite updates both naive+https:// and Base64-encoded http2://, and naive-client.json remains valid
rewrite_links_port "$SEKAI_LINKS" "$2/rewritten.txt" 8443
grep -qx 'naive+https://sekai:mypass123@example.com:8443?security=tls&sni=example.com&padding=true#Sekai-Naive' "$2/rewritten.txt"
expected_sr_8443="$(build_naive_shadowrocket_link sekai mypass123 example.com 8443)"
grep -qxF "$expected_sr_8443" "$2/rewritten.txt"
PRIMARY_LINK="$(head -n 1 "$2/rewritten.txt")"
save_naive_client_config
jq -e '.proxy == "https://sekai:mypass123@example.com:8443"' "$NAIVE_CLIENT_CONFIG" >/dev/null
''')


if __name__ == "__main__":
    unittest.main()
