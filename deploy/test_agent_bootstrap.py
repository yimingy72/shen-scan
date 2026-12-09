"""Run the real bootstrap in a temporary filesystem with fixture tools.

No root, package installation, metadata service or cloud account is required.
Only the browser deadline is shortened; GNU timeout and its process-group
signals are real. Run: python3 deploy/test_agent_bootstrap.py
"""

import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import unittest


class AgentBootstrapTest(unittest.TestCase):
    def test_browser_success(self):
        self.run_bootstrap("success")

    def test_browser_failure(self):
        self.run_bootstrap("failure")

    def test_browser_timeout_kills_descendants(self):
        self.run_bootstrap("timeout")

    def test_browser_timeout_env_override(self):
        self.run_bootstrap("success", extra_env={"SCAN_BROWSER_INSTALL_TIMEOUT": "22m"}, expected_timeout="22m")

    def test_required_tool_failure_stops_bootstrap(self):
        self.run_bootstrap("required-failure")

    def run_bootstrap(self, mode, extra_env=None, expected_timeout="15m"):
        timeout_binary = shutil.which("timeout")
        self.assertIsNotNone(timeout_binary, "GNU timeout is required")
        with tempfile.TemporaryDirectory(prefix="shen-bootstrap-test-") as directory:
            root = Path(directory)
            source = root / "package"
            install = root / "opt/scan-agent"
            state = root / "var/lib"
            mock_bin = root / "mock-bin"
            tool_bin = root / "usr/local/bin"
            for path in (source / "browser", source / "licenses", state, mock_bin,
                         tool_bin, root / "etc/systemd/system", root / "usr/share/nmap"):
                path.mkdir(parents=True, exist_ok=True)

            def executable(path, body):
                path.write_text("#!/bin/sh\nset -eu\n" + body)
                path.chmod(0o755)

            for name in ("scan-agent", "masscan", "nuclei", "httpx", "web-probe-worker", "cloud-fixture.sh"):
                executable(source / name, "exit 0\n")
            executable(source / "fingerprint-worker", '''
test "$TEST_MODE" != required-failure
printf '%s\\n' fixture-bundle
''')
            (source / "ca.crt").write_text("fixture-public-ca\n")
            (source / "agent.env").write_text("AGENT_CONTROL_URL=https://fixture.invalid\nAGENT_VALIDATION_FIXTURE=false\n")
            (root / "usr/share/nmap/nmap-service-probes").write_text("fixture-probes\n")
            executable(mock_bin / "apt-get", "exit 0\n")
            executable(mock_bin / "nmap", "echo fixture-nmap\n")
            executable(mock_bin / "metadata", "printf 'i-fixture\\nfixture-zone\\n'\n")
            executable(mock_bin / "systemctl", '''
printf '%s\\n' "$*" >> "$TEST_ROOT/systemctl-calls"
''')
            executable(mock_bin / "timeout", f'''
test "$1" = --signal=KILL
test "$2" = {expected_timeout}
shift 2
exec "$TEST_TIMEOUT" --signal=KILL 0.4s "$@"
''')
            # This tree deliberately exits its top-level shell on TERM while
            # descendants ignore TERM. A TERM/kill-after wrapper can orphan it.
            executable(source / "browser/install.sh", '''
test -s "$TEST_ROOT/opt/scan-agent/fingerprint-bundle.txt"
grep -q '^AGENT_INSTANCE_ID=i-fixture$' "$TEST_ROOT/opt/scan-agent/agent.env"
echo started > "$TEST_ROOT/browser-started"
: > "$TEST_ROOT/var/lib/shen-browser-runtime.ready"
case "$TEST_MODE" in
  success)
    echo '{"browser_ready":true,"stage":"ready"}' > "$TEST_ROOT/var/lib/shen-browser-install-status.json"
    ;;
  failure)
    echo '{"browser_ready":false,"stage":"official-signing-key"}' > "$TEST_ROOT/var/lib/shen-browser-install-status.json"
    exit 1
    ;;
  timeout)
    echo '{"browser_ready":true,"stage":"stale"}' > "$TEST_ROOT/var/lib/shen-browser-install-status.json"
    echo $$ >> "$TEST_ROOT/pids"
    trap 'exit 0' TERM
    sh -c 'trap "" TERM; echo $$ >> "$TEST_ROOT/pids"; sleep 60 & echo $! >> "$TEST_ROOT/pids"; wait' &
    wait
    ;;
esac
''')
            script_path = Path(os.environ.get("AGENT_BOOTSTRAP_SCRIPT", Path(__file__).with_name("agent-bootstrap.sh")))
            script = script_path.read_text()
            for path in ("/opt/scan-agent", "/usr/local/bin", "/etc/systemd/system",
                         "/usr/share/nmap/nmap-service-probes", "/var/lib"):
                script = script.replace(path, str(root) + path)
            script = script.replace("/usr/bin/python3", str(mock_bin / "metadata"))
            (source / "agent-bootstrap.sh").write_text(script)
            (source / "agent-bootstrap.sh").chmod(0o755)
            environment = dict(os.environ, TEST_MODE=mode, TEST_ROOT=str(root), TEST_TIMEOUT=timeout_binary,
                               PATH=f"{mock_bin}:{tool_bin}:/usr/bin:/bin")
            environment.pop("SCAN_BROWSER_INSTALL_TIMEOUT", None)
            if extra_env:
                environment.update(extra_env)
            process = subprocess.Popen([str(source / "agent-bootstrap.sh"), str(source)], env=environment,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
            try:
                output, error = process.communicate(timeout=6)
                if mode == "required-failure":
                    self.assertNotEqual(process.returncode, 0)
                    self.assertFalse((root / "browser-started").exists())
                    self.assertFalse((root / "systemctl-calls").exists())
                    return
                self.assertEqual(process.returncode, 0, (output, error))
                self.assertTrue((root / "browser-started").exists())
                self.assertIn("restart scan-agent.service", (root / "systemctl-calls").read_text())
                service_unit = (root / "etc/systemd/system/scan-agent.service").read_text()
                self.assertIn("CacheDirectory=scan-agent\n", service_unit)
                self.assertIn("Environment=HOME=/root\n", service_unit)
                self.assertIn("Environment=XDG_CACHE_HOME=/var/cache/scan-agent\n", service_unit)
                self.assertIn("Environment=FINGERPRINT_CACHE_DIR=/var/cache/scan-agent\n", service_unit)
                self.assertIn("AGENT_CA_FILE=" + str(install / "ca.crt"), (install / "agent.env").read_text())
                self.assertEqual((install / "agent.env").stat().st_mode & 0o777, 0o600)
                self.assertEqual((state / "shen-browser-runtime.ready").exists(), mode == "success")
                status = json.loads((state / "shen-browser-install-status.json").read_text())
                self.assertEqual(status["browser_ready"], mode == "success")
                self.assertEqual(status["stage"], {"success": "ready", "failure": "official-signing-key",
                                                   "timeout": "bootstrap-timeout"}[mode])
                if mode == "timeout":
                    pids = (root / "pids").read_text().splitlines()
                    self.assertEqual(len(pids), 3)
                    for pid in pids:
                        stat = Path(f"/proc/{pid}/stat")
                        if stat.exists():
                            self.assertEqual(stat.read_text().rsplit(")", 1)[1].split()[0], "Z",
                                             f"installer descendant {pid} still running")
            finally:
                # Keep even a regressed timeout from leaving fixture processes.
                if (root / "pids").exists():
                    for pid in (root / "pids").read_text().splitlines():
                        try:
                            os.kill(int(pid), signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                process.communicate(timeout=2)


if __name__ == "__main__":
    unittest.main()
