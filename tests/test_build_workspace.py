"""Exercise the build workspace with offline substitutes for downloaded tools."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "sekai.sh"
SETUP = r'''
source "$1" help >/dev/null
export FIXTURE="$2"
NAIVE_BUILD_ROOT="$FIXTURE/builds"
NAIVE_BIN="$FIXTURE/caddy"
NAIVE_XCADDY_BIN="$FIXTURE/xcaddy"
NAIVE_GO_DIR="$FIXTURE/installed-go"
NAIVE_GO_BIN="$NAIVE_GO_DIR/bin/go"
naive_go_command() { printf '%s\n' "$FIXTURE/go"; }
ensure_naive_service_user() { :; }
mktemp() {
  if [[ "$1" == -d && "${!#}" != "$FIXTURE/"* ]]; then
    echo "build requested a directory outside the fixture: ${!#}" >&2
    return 1
  fi
  command mktemp "$@"
}
'''

# Both commands record the environment as observed by a child process.
RECORD_PATHS = r'''
printf '%s\n' "${TMPDIR:-}" "${GOTMPDIR:-}" "${GOPATH:-}" "${GOCACHE:-}" "${GOMODCACHE:-}" >"$FIXTURE/${0##*/}.paths"
for scratch in "$TMPDIR" "$GOTMPDIR"; do
  [[ "$scratch" == "$FIXTURE/builds/"* ]]
  touch "$scratch/temporary-data"
done
'''
GO = RECORD_PATHS + r'''
cp "$FIXTURE/xcaddy.fixture" "$GOBIN/xcaddy"
'''
XCADDY = RECORD_PATHS + r'''
if [[ "$1" != build ]]; then exit 2; fi
[[ "$GOMODCACHE" == "$FIXTURE/builds/"* ]]
mkdir -p "$GOMODCACHE/readonly"
touch "$GOMODCACHE/readonly/module"
chmod 555 "$GOMODCACHE/readonly"
if [[ "$FAIL_BUILD" == 1 ]]; then exit 1; fi
while [[ "$1" != --output ]]; do shift; done
cp "$FIXTURE/caddy.fixture" "$2"
'''
CADDY = r'''
case "$1" in
  list-modules) echo http.handlers.forward_proxy ;;
  version) echo built-for-test ;;
  *) exit 2 ;;
esac
'''


class BuildWorkspaceTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="sekai-build-test.")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.builds = self.root / "builds"
        self.builds.mkdir()
        self.sentinel = self.builds / "another-build"
        self.sentinel.mkdir()
        for name, body in (("go", GO), ("xcaddy.fixture", XCADDY), ("caddy.fixture", CADDY)):
            tool = self.root / name
            tool.write_text("#!/usr/bin/env bash\nset -eu\n" + body)
            tool.chmod(0o755)

    def shell(self, code, fail_build=False):
        process = subprocess.run(
            ["bash", "-c", code, "_", str(SCRIPT), str(self.root)],
            text=True, capture_output=True, stdin=subprocess.DEVNULL,
            env={**os.environ, "FAIL_BUILD": str(int(fail_build)),
                 "GOMODCACHE": str(self.root / "host-go-cache")},
        )
        self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
        return process.stdout.strip()

    def test_default_build_location(self):
        value = self.shell('source "$1" help >/dev/null; printf "%s" "${NAIVE_BUILD_ROOT:-}"')
        self.assertEqual(value, "/var/tmp")

    def run_build(self, fail_build):
        status = self.shell(SETUP + '''
build_then_continue() {
  build_naive_caddy_binary
  [[ -z "$(find "$NAIVE_BUILD_ROOT" -mindepth 1 -maxdepth 1 ! -name another-build -print)" ]]
}
run_menu_action build_then_continue
printf '%s\\n' "$MENU_ACTION_RC"
''', fail_build).splitlines()[-1]
        self.assertEqual(status, "1" if fail_build else "0")
        workspaces = set()
        keys = ("TMPDIR", "GOTMPDIR", "GOPATH", "GOCACHE", "GOMODCACHE")
        for name in ("go", "xcaddy"):
            paths = (self.root / (name + ".paths")).read_text().splitlines()
            self.assertEqual(len(paths), len(keys))
            for key, value in zip(keys, paths):
                path = Path(value)
                self.assertIn(self.builds, path.parents, f"{name} {key}={value}")
                workspaces.add(path.relative_to(self.builds).parts[0])
                self.assertFalse(path.exists(), f"{name} left {key} behind: {path}")
        self.assertEqual(len(workspaces), 1)
        self.assertEqual(list(self.builds.iterdir()), [self.sentinel])

    def test_success_installs_binary_and_removes_only_its_workspace(self):
        self.run_build(fail_build=False)
        binary = self.root / "caddy"
        self.assertTrue(os.access(binary, os.X_OK))
        self.assertEqual(binary.read_bytes(), (self.root / "caddy.fixture").read_bytes())

    def test_failed_build_cleans_workspace_and_preserves_installed_binary(self):
        binary = self.root / "caddy"
        binary.write_text("previous binary")
        self.run_build(fail_build=True)
        self.assertEqual(binary.read_text(), "previous binary")

    def test_failed_toolchain_download_cleans_workspace(self):
        self.shell(SETUP + r'''
naive_go_arch() { echo amd64; }
curl() {
  if [[ "$*" == *"$NAIVE_GO_RELEASES_URL"* ]]; then
    echo '[{"stable":true,"version":"go1.26.0","files":[{"os":"linux","arch":"amd64","kind":"archive","filename":"go.tar.gz","sha256":"unused"}]}]'
    return
  fi
  printf '%s\n' "${!#}" >"$FIXTURE/archive-path"
  return 1
}
run_menu_action install_naive_go_toolchain
[[ "$MENU_ACTION_RC" != 0 ]]
''')
        archive = Path((self.root / "archive-path").read_text().strip())
        self.assertIn(self.builds, archive.parents)
        self.assertEqual(list(self.builds.iterdir()), [self.sentinel])

    def test_menu_action_releases_its_files_and_preserves_parent_files(self):
        self.shell(SETUP + r'''
SEKAI_STAGING="$FIXTURE"
touch "$FIXTURE/parent"
cleanup_paths+=("$FIXTURE/parent")
action() {
  touch "$FIXTURE/child"
  cleanup_paths+=("$FIXTURE/child")
  return "$1"
}
for status in 0 1; do
  run_menu_action action "$status"
  [[ "$MENU_ACTION_RC" == "$status" ]]
  [[ -e "$FIXTURE/parent" && ! -e "$FIXTURE/child" ]]
done
''')
