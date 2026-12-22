#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Optional loopback tests using the TailChaser reference test reflector."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

root = Path(__file__).resolve().parents[1]
tc = Path(os.environ.get("TAILCHASER", root.parent / "TailChaser"))
if not (tc / "tests/e2e_simplex.py").is_file():
    sys.exit("Set TAILCHASER to the TailChaser source directory for this optional test.")
sys.path.insert(0, str(tc / "tests"))
from e2e_simplex import Reflector


def exercise(proto, tmp):
    key = "test-password" if proto == 2 else None
    ref = Reflector(str(tmp), proto=proto, auth_key=key)
    cfg, log = tmp / "test.conf", tmp / "test.log"
    cfg.write_text(f"""[reflector]
host = 127.0.0.1:{ref.port}
callsign = ON0MON
email = test@example.org
protocol = {proto}
auth_key = {key or ""}
pki_dir = {tmp}/pki
""")
    client = subprocess.Popen([root / "tx-mon", "-c" if proto == 2 else "--config", cfg, "--plain", "-l", log,
                               "1745", "on0*"], stdout=subprocess.PIPE, text=True)
    try:
        assert ref.wait("select", 10, pred=lambda tg: tg == 1745), ref.all("session-error")
        assert ref.wait("udp-hb", 2)
        assert ref.all("auth")[-1][1] == ("ON0MON", True)
        if proto == 3:
            assert ref.all("cert-login")[-1][1] == "ON0MON" and ref.all("udp-initial")
        silence = [bytes.fromhex("f8 ff fe")] * 16  # Opus silence, 20 ms per packet
        ref.talk(1745, "ON4DROP", silence)
        time.sleep(0.1)
        ref.talk(1745, "ON0AAC", silence)
        deadline = time.monotonic() + 2
        while "END " not in log.read_text() and time.monotonic() < deadline:
            time.sleep(0.05)
        report = log.read_text()
        assert "ON4DROP" not in report and "TG 1745 PTT" in report, report
        assert report.count("NO VOICE") == 1 and "silence" in report, report
        assert "ON0AAC" in report and "RMS" in report and "PEAK" in report, report
        assert not ref.all("audio") and not ref.all("flush") and not ref.all("monitor")
        print(f"PASS  v{proto} login, UDP, selected TG, filtering, silent PTT and receive-only operation")
    finally:
        client.terminate()
        output, _ = client.communicate(timeout=4)
        ref.close()
        if sys.exc_info()[0]:
            print(output, file=sys.stderr)
    assert log.read_text() == output and client.returncode == 0


class ManualApproval(Reflector):
    approved = False

    def _sign(self, csr):
        self.ev("submitted", csr)
        if not self.approved:
            return "waiting", ""  # An unsigned request must not count as a login.
        return super()._sign(csr)


def enrollment(tmp):
    ref = ManualApproval(str(tmp))
    conf, pki = tmp / "monitor.conf", tmp / "identity"
    cmd = [root / "tx-mon", "--config", conf]
    client = None
    try:
        for first in (True, False):
            mark = ref.mark()
            client = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, text=True)
            details = f"127.0.0.1\n{ref.port}\non0mon\ncert\nmonitor@example.org\n{pki}\n"
            client.stdin.write(details if first else "\n" * 6)
            client.stdin.flush()
            assert ref.wait("disconnect", 8, mark), ref.all("session-error")
            assert ref.all("submitted", mark) and client.poll() is None
            assert conf.stat().st_mode & 0o777 == 0o600
            assert (pki / "ON0MON.key").stat().st_mode & 0o777 == 0o600
            assert not (pki / "ON0MON.crt").exists() and not ref.all("cert-login")
            if first:
                # Resume a pending request with Enter at each prompt.
                original_mtime = (pki / "ON0MON.csr").stat().st_mtime_ns
                client.send_signal(signal.SIGINT)
                out, _ = client.communicate(timeout=3)
                assert client.returncode == -signal.SIGINT and "verified" not in out, out
            else:
                ref.approved = True
                out, _ = client.communicate(timeout=42)
                assert client.returncode == 0 and "Waiting for sysop approval" in out, out
                assert "login verified for ON0MON" in out, out
        requests = [csr for _, csr in ref.all("submitted")]
        assert requests == [(pki / "ON0MON.csr").read_text()] * 3
        assert (pki / "ON0MON.csr").stat().st_mtime_ns == original_mtime
        assert (pki / "ON0MON.crt").is_file() and ref.signed == 1
        # A configured identity logs in directly without asking for another signature.
        check = subprocess.run(cmd, input="\n" * 6, capture_output=True, timeout=8, text=True)
        assert check.returncode == 0 and "login verified" in check.stdout, check
        assert ref.signed == 1 and len(ref.all("cert-login")) == 2
        assert not ref.all("select") and not ref.all("nodeinfo") and not ref.all("udp-hb")
        print("PASS  pending approval, interruption, CSR reuse, automatic retry and verified certificate login")
    finally:
        if client and client.poll() is None:
            client.kill()
            client.communicate()
        ref.close()


for version in [2, 3]:
    with tempfile.TemporaryDirectory() as directory:
        exercise(version, Path(directory))
with tempfile.TemporaryDirectory() as directory:
    enrollment(Path(directory))
