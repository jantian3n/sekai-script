"""Coexistence lifecycle regressions. Every path and service action is sandboxed."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(os.environ.get('COEXIST_SCRIPT', Path(__file__).resolve().parents[1] / 'sekai.sh'))

PRELUDE = r'''
set -Eeuo pipefail
source "$1" help >/dev/null
SEKAI_DIR="$2/runtime"; SEKAI_BACKUPS="$SEKAI_DIR/backups"; SEKAI_STAGING="$SEKAI_DIR/staging"
SEKAI_BIN="$2/bin/sekai"
XRAY_USERS_FILE="$SEKAI_DIR/xray-users.json"; XRAY_USERS_LOCK="$SEKAI_DIR/.xray-users.lock"
SEKAI_QUOTA_SERVICE="$2/sekai-quota.service"; SEKAI_QUOTA_TIMER="$2/sekai-quota.timer"
SEKAI_STATE="$SEKAI_DIR/state.json"; SEKAI_LINKS="$SEKAI_DIR/share-links.txt"
XRAY_CONFIG_DIR="$2/xray"; XRAY_CONFIG="$XRAY_CONFIG_DIR/config.json"; XRAY_CERT_DIR="$XRAY_CONFIG_DIR/cert"
XRAY_CERT="$XRAY_CERT_DIR/cert.pem"; XRAY_KEY="$XRAY_CERT_DIR/key.pem"
NAIVE_CONFIG_DIR="$2/naive"; NAIVE_CONFIG="$NAIVE_CONFIG_DIR/Caddyfile"; NAIVE_CERT_DIR="$NAIVE_CONFIG_DIR/cert"
NAIVE_CERT="$NAIVE_CERT_DIR/cert.pem"; NAIVE_KEY="$NAIVE_CERT_DIR/key.pem"; NAIVE_SITE_ROOT="$2/naive/site"
NAIVE_UNIT="$2/naive/unit"; NAIVE_DATA_DIR="$2/naive/data"; NAIVE_CLIENT_CONFIG="$SEKAI_DIR/naive-client.json"
EVENTS="$2/events"; : >"$EVENTS"
systemctl() { printf '%s\n' "$*" >>"$EVENTS"; [[ "$1" != is-active ]]; }
journalctl() { printf '%s\n' "$*" >>"$EVENTS"; }
fix_runtime_permissions() { :; }; fix_naive_runtime_permissions() { :; }
ensure_directories
'''


class CoexistenceTests(unittest.TestCase):
    def shell(self, code, success=True):
        with tempfile.TemporaryDirectory(prefix='sekai.self-test.', dir='/tmp') as folder:
            result = subprocess.run(['bash', '-c', PRELUDE + code, '_', str(SCRIPT), folder],
                                    text=True, capture_output=True,
                                    env={**os.environ, 'SEKAI_TEST_MODE': '1'})
        if success:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def test_defaults_and_metadata_are_service_specific(self):
        self.shell(r'''
set_service_context naive; [[ "$(default_listen_port)" == 443 ]]
PRIMARY_LINK=naive-link; SECONDARY_LINK=; save_links; save_state naive 443 '' example.com user
set_service_context xray; [[ "$(default_listen_port)" == 8443 ]]
[[ -z "$(saved_state_field uuid)" ]]; PRIMARY_LINK=xray-link; save_links
save_state "$PROFILE_REALITY_RAW" 8443 uuid
set_service_context naive; [[ "$(saved_state_field domain)" == example.com ]]; grep -qx naive-link "$SEKAI_LINKS"
set_service_context xray; [[ "$(saved_state_field port)" == 8443 ]]; grep -qx xray-link "$SEKAI_LINKS"
[[ -n "$(find "$SEKAI_STATE" -type f -perm 0600 -print)" ]]
''')

    def test_legacy_migration_never_reimports_removed_service(self):
        self.shell(r'''
printf '%s\n' '{"profile":"naive","service":"caddy-naive","domain":"old.example.com","port":443,"username":"old"}' >"$SEKAI_DIR/state.json"
printf 'secret-link\n' >"$SEKAI_DIR/share-links.txt"
migrate_legacy_state; set_service_context naive
[[ "$(saved_state_field domain)" == old.example.com ]]; grep -qx secret-link "$SEKAI_LINKS"
printf '{"profile":"naive","domain":"new.example.com","port":9443}' >"$SEKAI_STATE"
migrate_legacy_state; [[ "$(saved_state_field domain)" == new.example.com ]]
rm "$SEKAI_STATE" "$SEKAI_LINKS"; migrate_legacy_state; [[ ! -f "$SEKAI_STATE" ]]
[[ ! -s "$EVENTS" ]]
''')

    def test_configured_port_conflict_is_rejected_without_stopping_service(self):
        result = self.shell(r'''
set_service_context naive; save_state naive 443 '' example.com user
set_service_context xray
port_query_works() { return 0; }; port_is_listening() { return 1; }
if (ensure_port_available_for_xray 443); then exit 9; fi
[[ ! -s "$EVENTS" ]]
''')
        self.assertIn('443', result.stdout)

    def test_live_other_service_conflict_is_never_cleared(self):
        self.shell(r'''
set_service_context xray
port_query_works() { return 0; }; port_is_listening() { return 0; }
port_owned_only_by_service() { [[ "$1" == "$NAIVE_SERVICE" ]]; }; service_owns_port() { return 1; }
if (ensure_port_available_for_xray 443); then exit 9; fi
[[ ! -s "$EVENTS" ]]
''')

    def test_scoped_rollback_preserves_other_service_newer_changes(self):
        self.shell(r'''
set_service_context naive; save_state naive 443 '' example.com user; PRIMARY_LINK=old-naive; save_links
printf old-naive >"$NAIVE_CONFIG"
set_service_context xray; save_state "$PROFILE_REALITY_RAW" 8443 uuid; PRIMARY_LINK=old-xray; save_links
printf old-xray >"$XRAY_CONFIG"; make_backup >/dev/null; backup="$BACKUP_PATH"
printf new-naive >"$NAIVE_CONFIG"; printf new-naive-link >"$SEKAI_DIR/naive-links.txt"
printf new-xray >"$XRAY_CONFIG"; printf new-xray-link >"$SEKAI_LINKS"
restore_backup_files "$backup"; restore_backup_services "$backup"
grep -qx old-xray "$XRAY_CONFIG"; grep -qx old-xray "$SEKAI_LINKS"
grep -qx new-naive "$NAIVE_CONFIG"; grep -qx new-naive-link "$SEKAI_DIR/naive-links.txt"
! grep -q caddy-naive "$EVENTS"
''')

    def test_remove_xray_preserves_naive_state_links_and_config(self):
        self.shell(r'''
set_service_context naive; save_state naive 443 '' example.com user; PRIMARY_LINK=naive; save_links
printf naive >"$NAIVE_CONFIG"
set_service_context xray; save_state "$PROFILE_REALITY_RAW" 8443 uuid; PRIMARY_LINK=xray; save_links
for file in "$XRAY_USERS_FILE" "$XRAY_USERS_LOCK" "$SEKAI_QUOTA_SERVICE" "$SEKAI_QUOTA_TIMER"; do
  [[ "$file" == "$2/"* ]] || { echo "Unsafe test fixture: $file" >&2; exit 1; }
  touch "$file"
done
printf xray >"$XRAY_CONFIG"; remove_active_profile_files
[[ ! -e "$XRAY_USERS_FILE" && ! -e "$XRAY_USERS_LOCK" && ! -e "$SEKAI_QUOTA_SERVICE" && ! -e "$SEKAI_QUOTA_TIMER" ]]
[[ ! -f "$XRAY_CONFIG" && ! -f "$SEKAI_STATE" ]]
set_service_context naive; [[ "$(saved_state_field port)" == 443 ]]; grep -qx naive "$SEKAI_LINKS"; grep -qx naive "$NAIVE_CONFIG"
''')

    def test_local_target_and_dependency_guards(self):
        self.shell(r'''
set_service_context naive; save_state naive 443 '' example.com user; printf naive >"$NAIVE_CONFIG"
set_service_context xray
naive_service_is_active() { return 0; }; probe_reality_target() { [[ "$1|$2|$3" == '127.0.0.1|example.com|443' ]] && echo 10; }
select_local_naive_target
[[ "$REALITY_TARGET_HOST|$REALITY_TARGET_PORT|$REALITY_SERVER_NAME|$REALITY_TARGET_SOURCE" == '127.0.0.1|443|example.com|naive' ]]
save_state "$PROFILE_REALITY_RAW" 8443 uuid
set_service_context naive
if (assert_naive_change_safe 9443 example.com); then exit 9; fi
if (assert_naive_change_safe 443 changed.example.com); then exit 9; fi
if (remove_active_profile_files); then exit 9; fi
[[ -f "$NAIVE_CONFIG" ]]; assert_naive_change_safe 443 example.com
''')

    def test_local_target_requires_running_naive_and_probe(self):
        self.shell(r'''
set_service_context naive; save_state naive 443 '' example.com user; printf naive >"$NAIVE_CONFIG"
set_service_context xray; naive_service_is_active() { return 1; }; probe_reality_target() { echo 1; }
if (select_local_naive_target); then exit 9; fi
naive_service_is_active() { return 0; }; probe_reality_target() { return 1; }
if (select_local_naive_target); then exit 9; fi
''')

    def test_external_target_clears_dependency_and_self_loop_is_rejected(self):
        self.shell(r'''
set_service_context xray; REALITY_TARGET_SOURCE=naive
select_number() { PROMPT_RESULT=1; }; select_manual_target() { REALITY_TARGET_HOST=example.com; REALITY_TARGET_PORT=443; REALITY_SERVER_NAME=example.com; }
select_reality_target; [[ "$REALITY_TARGET_SOURCE" == external ]]; validate_reality_target_for_listener 8443
REALITY_TARGET_HOST=127.0.0.1; REALITY_TARGET_PORT=8443
if (validate_reality_target_for_listener 8443); then exit 9; fi
REALITY_TARGET_HOST=::1
if (validate_reality_target_for_listener 8443); then exit 9; fi
''')

    def test_dual_service_commands_require_selection_and_route_explicitly(self):
        result = self.shell(r'''
set_service_context naive; save_state naive 443 '' example.com user
set_service_context xray; save_state "$PROFILE_REALITY_RAW" 8443 uuid
if (select_managed_service ''); then exit 9; fi
select_managed_service naive; [[ "$(active_service_name)" == caddy-naive ]]; show_log naive
select_managed_service xray; [[ "$(active_service_name)" == xray ]]; show_log xray
grep -q -- '-u caddy-naive' "$EVENTS"; grep -q -- '-u xray' "$EVENTS"
show_links >/dev/null 2>&1 || :
''')
        self.assertIn('xray|naive', result.stdout)


    def test_legacy_local_dependency_is_detected_from_xray_config(self):
        self.shell(r"""
set_service_context naive; save_state naive 443 '' example.com user; printf naive >"$NAIVE_CONFIG"
set_service_context xray; save_state "$PROFILE_REALITY_RAW" 8443 uuid
jq -n '{inbounds:[{port:8443,streamSettings:{realitySettings:{target:"127.0.0.1:443",serverNames:["example.com"]}}}]}' >"$XRAY_CONFIG"
set_service_context naive
if (assert_naive_change_safe 9443 example.com); then exit 9; fi
if (remove_active_profile_files); then exit 9; fi
""")

    def test_failed_modify_state_write_rolls_back_only_xray(self):
        self.shell(r"""
set_service_context naive; save_state naive 443 '' example.com user; PRIMARY_LINK=naive-link; save_links
printf naive >"$NAIVE_CONFIG"
set_service_context xray; save_state "$PROFILE_REALITY_RAW" 8443 uuid
jq -n '{inbounds:[{port:8443,streamSettings:{realitySettings:{target:"example.com:443"}}}]}' >"$XRAY_CONFIG"; PRIMARY_LINK='vless://uuid@example.com:8443?'; save_links
prompt_with_validator() { PROMPT_RESULT=9443; }; ensure_port_available_for_service() { :; }
xray() { return 0; }; restart_xray() { echo restart-xray >>"$EVENTS"; }; wait_for_xray_listener() { return 0; }
open_firewall() { :; }; update_state_port() { return 1; }
if modify_profile_port "$PROFILE_REALITY_RAW"; then exit 9; fi
[[ "$(jq -r '.inbounds[0].port' "$XRAY_CONFIG")" == 8443 ]]
[[ "$(saved_state_field port)" == 8443 ]]; grep -q ':8443?' "$SEKAI_LINKS"
grep -qx naive "$NAIVE_CONFIG"; grep -qx naive-link "$SEKAI_DIR/naive-links.txt"
! grep -q caddy-naive "$EVENTS"
""")

    def test_successful_xray_deploy_keeps_naive_running_and_metadata(self):
        self.shell(r"""
set_service_context naive; save_state naive 443 '' example.com user; PRIMARY_LINK=naive-link; save_links
printf naive >"$NAIVE_CONFIG"
set_service_context xray; printf '{}' >"$2/stage.json"; PRIMARY_LINK=xray-link
port_query_works() { return 0; }; port_is_listening() { return 1; }
xray() { return 0; }; wait_for_xray_listener() { return 0; }
deploy_profile "$PROFILE_REALITY_RAW" "$2/stage.json" 8443 uuid
! grep -q caddy-naive "$EVENTS"
set_service_context naive; grep -qx naive-link "$SEKAI_LINKS"; grep -qx naive "$NAIVE_CONFIG"
""")

    def test_cli_forwards_service_selection_and_read_only_legacy_is_not_migrated(self):
        self.shell(r"""
require_root_or_sudo() { :; }; install_self() { echo install-self >>"$EVENTS"; }
printf '{"profile":"naive","domain":"example.com","port":443}' >"$SEKAI_DIR/state.json"
printf 'legacy-link\n' >"$SEKAI_DIR/share-links.txt"
main link >"$2/link-output"; grep -q legacy-link "$2/link-output"
[[ ! -e "$SEKAI_DIR/.legacy-migrated" && ! -s "$EVENTS" ]]
main log naive; grep -q -- '-u caddy-naive' "$EVENTS"
set_service_context xray; save_state "$PROFILE_REALITY_RAW" 8443 uuid
wait_for_managed_listener() { [[ "$1:$2" == 'caddy-naive:443' ]]; }
main restart naive; grep -q 'restart caddy-naive' "$EVENTS"
""")


    def test_naive_scoped_rollback_does_not_restore_xray_snapshot(self):
        self.shell(r"""
set_service_context xray; save_state "$PROFILE_REALITY_RAW" 8443 old-uuid; PRIMARY_LINK=xray; save_links
printf old-xray >"$XRAY_CONFIG"
set_service_context naive; save_state naive 443 '' example.com user; PRIMARY_LINK=naive; save_links
printf old-naive >"$NAIVE_CONFIG"; printf old-unit >"$NAIVE_UNIT"
make_backup >/dev/null; backup="$BACKUP_PATH"
printf new-xray >"$XRAY_CONFIG"; printf new-xray-links >"$SEKAI_DIR/xray-links.txt"
printf new-naive >"$NAIVE_CONFIG"; printf new-unit >"$NAIVE_UNIT"; printf new-naive-link >"$SEKAI_LINKS"
restore_backup_files "$backup"; restore_backup_services "$backup"
grep -qx old-naive "$NAIVE_CONFIG"; grep -qx old-unit "$NAIVE_UNIT"; grep -qx naive "$SEKAI_LINKS"
grep -qx new-xray "$XRAY_CONFIG"; grep -qx new-xray-links "$SEKAI_DIR/xray-links.txt"
! grep -q xray "$EVENTS"
""")

    def test_full_backup_restores_both_service_metadata(self):
        self.shell(r"""
set_service_context naive; save_state naive 443 '' example.com user; PRIMARY_LINK=naive; save_links
set_service_context xray; save_state "$PROFILE_REALITY_RAW" 8443 uuid; PRIMARY_LINK=xray; save_links
make_backup all >/dev/null
rm "$SEKAI_DIR/naive-state.json" "$SEKAI_DIR/xray-state.json" "$SEKAI_DIR/naive-links.txt" "$SEKAI_DIR/xray-links.txt"
restore_backup_files "$BACKUP_PATH"
[[ "$(service_state_field naive domain)" == example.com && "$(service_state_field xray port)" == 8443 ]]
grep -qx naive "$SEKAI_DIR/naive-links.txt"; grep -qx xray "$SEKAI_DIR/xray-links.txt"
""")

    def test_install_rejects_silent_downgrade_from_newer_core(self):
        result = self.shell(r"""
installed_xray_version() { echo 'Xray 26.12.1 (Xray, Penetrates Everything.)'; }
fetch_installer() { echo fetch >>"$EVENTS"; return 1; }
if (install_xray); then exit 9; fi
[[ ! -s "$EVENTS" ]]
""")
        self.assertIn('降级', result.stdout)


    def test_full_backup_keeps_unmigrated_legacy_metadata(self):
        self.shell(r"""
printf '{"profile":"naive","port":443,"domain":"example.com"}' >"$SEKAI_DIR/state.json"
printf legacy-secret >"$SEKAI_DIR/share-links.txt"
make_backup all >/dev/null
rm "$SEKAI_DIR/state.json" "$SEKAI_DIR/share-links.txt"
restore_backup_files "$BACKUP_PATH"
[[ "$(service_state_field naive domain)" == example.com ]]
grep -qx legacy-secret "$SEKAI_DIR/share-links.txt"
""")

    def test_naive_site_failure_rolls_back_without_changing_xray(self):
        self.shell(r"""
set_service_context xray; save_state "$PROFILE_REALITY_RAW" 8443 uuid; printf xray >"$XRAY_CONFIG"
set_service_context naive; save_state naive 443 '' example.com user; PRIMARY_LINK=old-link; save_links
printf old-config >"$NAIVE_CONFIG"; printf old-site >"$NAIVE_SITE_ROOT/index.html"
printf new-config >"$2/stage.Caddyfile"; PRIMARY_LINK=new-link
port_query_works() { return 0; }; port_is_listening() { return 1; }
prepare_naive_site() { printf broken-site >"$NAIVE_SITE_ROOT/index.html"; return 1; }
write_naive_service_unit() { :; }; NAIVE_BIN=true; wait_for_naive_listener() { return 0; }
if deploy_naive naive "$2/stage.Caddyfile" 443 example.com user; then exit 9; fi
grep -qx old-config "$NAIVE_CONFIG"; grep -qx old-site "$NAIVE_SITE_ROOT/index.html"; grep -qx old-link "$SEKAI_LINKS"
grep -qx xray "$XRAY_CONFIG"; ! grep -q xray "$EVENTS"
""")

    def test_internal_self_test_preserves_host_services_and_files(self):
        with tempfile.TemporaryDirectory(prefix='sekai.self-test.', dir='/tmp') as folder:
            directory = Path(folder)
            stub = directory / 'systemctl'
            stub.write_text('#!/bin/sh\necho called >>"$SYSTEMCTL_CALLS"\nexit 1\n')
            stub.chmod(0o755)
            remove = directory / 'rm'
            remove.write_text('''#!/bin/sh
for arg do
  case "$arg" in
    /usr/local/*|/etc/*|/var/lib/*|/var/www/*)
      echo "$arg" >>"$BLOCKED_REMOVALS"
      exit 1 ;;
  esac
done
command -p rm "$@"
''')
            remove.chmod(0o755)
            removals = directory / 'blocked-removals'
            events = directory / 'events'
            result = subprocess.run(['bash', str(SCRIPT), '__self-test'], text=True,
                                    capture_output=True, env={**os.environ,
                                    'PATH': str(directory) + os.pathsep + os.environ['PATH'],
                                    'SYSTEMCTL_CALLS': str(events), 'BLOCKED_REMOVALS': str(removals),
                                    'SEKAI_TEST_MODE': '1'})
            if removals.exists():
                self.fail('Self-test attempted host file removal: ' + removals.read_text())
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertFalse(events.exists(), 'Self-test called the host systemctl')


    def test_migrated_reality_port_change_rejects_deployed_self_target(self):
        for target in ('127.0.0.1:9443', '[::1]:9443', 'localhost:9443'):
            with self.subTest(target=target):
                self.shell(r"""
printf '%s' '{"profile":"reality-raw-vision","service":"xray","port":8443,"uuid":"legacy-uuid"}' >"$SEKAI_DIR/state.json"
printf 'vless://legacy-uuid@example.com:8443?security=reality' >"$SEKAI_DIR/share-links.txt"
migrate_legacy_state; set_service_context xray
jq -n --arg target 'TARGET_VALUE' '{inbounds:[{port:8443,streamSettings:{realitySettings:{target:$target,serverNames:["example.com"]}}}]}' >"$XRAY_CONFIG"
cp "$XRAY_CONFIG" "$2/config-before"; cp "$SEKAI_STATE" "$2/state-before"; cp "$SEKAI_LINKS" "$2/links-before"
prompt_with_validator() { PROMPT_RESULT=9443; }; ensure_port_available_for_service() { :; }
xray() { return 0; }; restart_xray() { echo restart-xray >>"$EVENTS"; }; wait_for_xray_listener() { return 0; }
open_firewall() { :; }; ip() { return 0; }; getent() { return 0; }
if (modify_profile_port "$PROFILE_REALITY_RAW"); then exit 9; fi
cmp "$XRAY_CONFIG" "$2/config-before"; cmp "$SEKAI_STATE" "$2/state-before"; cmp "$SEKAI_LINKS" "$2/links-before"
[[ ! -s "$EVENTS" ]]
""".replace('TARGET_VALUE', target))


    def test_deployed_reality_target_fallback_preserves_external_ipv6_and_hostname(self):
        for target, host in (('[2001:db8::20]:9443', '2001:db8::20'),
                             ('example.com:9443', 'example.com')):
            with self.subTest(target=target):
                self.shell(r"""
set_service_context xray
printf '{"profile":"reality-raw-vision","port":8443}' >"$SEKAI_STATE"
jq -n --arg target 'TARGET_VALUE' '{inbounds:[{port:8443,streamSettings:{realitySettings:{target:$target}}}]}' >"$XRAY_CONFIG"
load_effective_reality_target
[[ "$REALITY_TARGET_HOST" == 'HOST_VALUE' && "$REALITY_TARGET_PORT" == 9443 ]]
ip() { return 0; }; getent() { return 0; }
validate_reality_target_for_listener 9443
""".replace('TARGET_VALUE', target).replace('HOST_VALUE', host))


    def test_atomic_install_failure_keeps_existing_destination(self):
        self.shell(r"""
printf original-content >"$2/destination"
if atomic_install_file "$2/missing-source" "$2/destination" 600; then exit 9; fi
grep -qx original-content "$2/destination"
""")

    def test_real_naive_preparation_write_failures_restore_snapshot(self):
        for failed_source in ('/tmp/sekai.naive-index.*', '/tmp/sekai.caddy-naive-unit.*'):
            with self.subTest(failed_source=failed_source):
                self.shell(r"""
set_service_context xray; save_state "$PROFILE_REALITY_RAW" 8443 uuid; printf xray-config >"$XRAY_CONFIG"
set_service_context naive; save_state naive 443 '' example.com old-user; PRIMARY_LINK=old-link; save_links
printf old-config >"$NAIVE_CONFIG"; printf old-unit >"$NAIVE_UNIT"
printf old-site >"$NAIVE_SITE_ROOT/index.html"; printf old-asset >"$NAIVE_SITE_ROOT/old-asset.css"
cp "$SEKAI_STATE" "$2/state-before"; cp "$SEKAI_LINKS" "$2/links-before"
printf new-config >"$2/stage.Caddyfile"; PRIMARY_LINK=new-link
port_query_works() { return 0; }; port_is_listening() { return 1; }
NAIVE_BIN=true; wait_for_naive_listener() { return 0; }
# Keep the real site/unit writers and atomic installer; fail only its underlying copy.
install() {
  if [[ "${3:-}" == FAILED_SOURCE ]]; then return 1; fi
  command install "$@"
}
if deploy_naive naive "$2/stage.Caddyfile" 443 example.com new-user; then exit 9; fi
grep -qx old-config "$NAIVE_CONFIG"; grep -qx old-unit "$NAIVE_UNIT"
grep -qx old-site "$NAIVE_SITE_ROOT/index.html"; grep -qx old-asset "$NAIVE_SITE_ROOT/old-asset.css"
cmp "$SEKAI_STATE" "$2/state-before"; cmp "$SEKAI_LINKS" "$2/links-before"
grep -qx xray-config "$XRAY_CONFIG"; ! grep -q xray "$EVENTS"
""".replace('FAILED_SOURCE', failed_source))


if __name__ == '__main__':
    unittest.main()
