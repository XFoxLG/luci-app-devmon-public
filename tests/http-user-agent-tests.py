"""Inspect curl requests on loopback; no upstream network or public requests."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import unittest


WATCH = Path(__file__).resolve().parents[1] / "ipk/data/usr/bin/devmon-watch.sh"


class ProbeUserAgentTests(unittest.TestCase):
    def test_actual_headers_and_explicit_overrides(self):
        shell = os.environ.get("DEVMON_TEST_MSYS_SHELL") if os.name == "nt" else None
        shell = shell or shutil.which("sh")
        curl = shutil.which("curl")
        self.assertIsNotNone(shell, "sh is required to run the watcher under test")
        self.assertIsNotNone(curl, "curl is required for wire-header proof")
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append((self.path, self.headers.get_all("User-Agent")))
                if self.path == "/eportal/redirectortosuccess.jsp":
                    self.send_response(302)
                    self.send_header("Location", "/eportal/success.jsp")
                else:
                    self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory(prefix="devmon-http-ua-") as temporary:
                work = Path(temporary)
                uci = work / "uci"
                uci.write_text(
                    "#!/bin/sh\n"
                    'case "$3" in\n'
                    ' devmon.main.http_user_agent)\n'
                    '  [ "${TEST_UA_CONFIG+x}" = x ] || exit 1\n'
                    '  printf "%s" "$TEST_UA_CONFIG" ;;\n'
                    ' devmon.main.http_target) printf "%s" "$TEST_HTTP_TARGETS" ;;\n'
                    ' devmon.main.ip_target) printf "%s" "$TEST_IP_TARGETS" ;;\n'
                    ' devmon.main.portal_probe_url) printf "%s" "$TEST_PORTAL_ROOT" ;;\n'
                    ' devmon.main.portal_success_url) printf "%s" "$TEST_PORTAL_SUCCESS" ;;\n'
                    ' devmon.main.portal_probe_timeout) printf 8 ;;\n'
                    ' devmon.main.evidence_dir) printf "%s" "$TEST_EVIDENCE" ;;\n'
                    ' *) exit 1 ;;\n'
                    'esac\n', encoding="utf-8", newline="\n",
                )
                uci.chmod(0o755)
                uptime = work / "uptime"
                uptime.write_text("1000.00 500.00\n", encoding="ascii")
                curl_home = work / "curl-home"
                curl_home.mkdir()
                (curl_home / ".curlrc").write_text(
                    'user-agent = "CurlrcMustNotAppear/1.0"\n', encoding="ascii"
                )
                address = "http://127.0.0.1:%d" % server.server_port
                base = os.environ.copy()
                if os.name == "nt":
                    # Keep the selected POSIX shell's parsing and signal tools
                    # ahead of native Windows BusyBox applets in this fixture.
                    base["PATH"] = str(Path(shell).parent) + os.pathsep + base["PATH"]
                base.update({
                    "DEVMON_UCI_CMD": uci.as_posix(),
                    "DEVMON_CURL_CMD": Path(curl).as_posix(),
                    "DEVMON_UPTIME": uptime.as_posix(),
                    "TEST_EVIDENCE": (work / "evidence").as_posix(),
                    "TEST_HTTP_TARGETS": " ".join(
                        address.replace("127.0.0.1", "localhost") + path
                        for path in ("/domain-a", "/domain-b")
                    ),
                    "TEST_IP_TARGETS": address + "/ip-a " + address + "/ip-b",
                    "TEST_PORTAL_ROOT": address + "/",
                    "TEST_PORTAL_SUCCESS": address + "/eportal/redirectortosuccess.jsp",
                    "CURL_HOME": curl_home.as_posix(),
                    "HTTP_PROXY": "http://127.0.0.1:1",
                    "http_proxy": "http://127.0.0.1:1",
                    "ALL_PROXY": "http://127.0.0.1:1",
                    "all_proxy": "http://127.0.0.1:1",
                })
                for key in ("DEVMON_HTTP_USER_AGENT", "DEVMON_HTTP_TEST_ONCE",
                            "DEVMON_PORTAL_TEST_ONCE", "TEST_UA_CONFIG"):
                    base.pop(key, None)
                cases = (
                    ("missing-config", None, None, None),
                    ("empty-config", "", None, None),
                    ("stored-FF", "FF", None, "FF"),
                    ("explicit-config", "ConfigClient/1.0", None, "ConfigClient/1.0"),
                    ("environment-override", "ConfigClient/1.0", "EnvClient/2.0", "EnvClient/2.0"),
                    ("empty-environment", "ConfigClient/1.0", "", None),
                )
                expected_paths = {"/", "/eportal/redirectortosuccess.jsp",
                                  "/ip-a", "/ip-b", "/domain-a", "/domain-b"}
                for name, configured, override, expected in cases:
                    with self.subTest(case=name):
                        requests.clear()
                        env = base.copy()
                        if configured is not None:
                            env["TEST_UA_CONFIG"] = configured
                        if override is not None:
                            env["DEVMON_HTTP_USER_AGENT"] = override
                        watch_dir = work / name
                        env["DEVMON_WATCH_DIR"] = watch_dir.as_posix()
                        for mode in ("DEVMON_HTTP_TEST_ONCE", "DEVMON_PORTAL_TEST_ONCE"):
                            once_env = {**env, mode: "1"}
                            result = subprocess.run(
                                [shell, WATCH.as_posix()], env=once_env,
                                capture_output=True, text=True, timeout=40,
                            )
                            self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(len(requests), 6, requests)
                        self.assertEqual({path for path, _ in requests}, expected_paths)
                        for path, headers in requests:
                            self.assertEqual(headers, None if expected is None else [expected],
                                             "%s %s sent unexpected UA: %r" % (name, path, headers))
                        for filename in ("http.result", "ip.result"):
                            state = json.loads((watch_dir / filename).read_text(encoding="utf-8"))
                            self.assertEqual((state["ok"], state["total"]), (2, 2), state)
                        portal = (watch_dir / "spool/portal.tsv").read_text(encoding="utf-8").split("\t")
                        self.assertEqual(portal[5], "success-literal", portal)
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()


if __name__ == "__main__":
    unittest.main()
