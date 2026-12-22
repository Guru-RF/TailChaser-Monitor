#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the setup prompts without contacting any server."""
import os
from pathlib import Path
import pty
import select
import signal
import subprocess
import tempfile
import termios

binary = Path(__file__).resolve().parents[1] / "tx-mon"


def setup(answers, *options, status=0):
    p = subprocess.run([binary, "--config", *options], input=answers, env=env,
                       capture_output=True, text=True, timeout=5)
    assert p.returncode == status, p
    return p.stdout + p.stderr


def interrupt_password():
    master, slave = pty.openpty()
    p = subprocess.Popen([binary, "--config", tmp / "interrupted.conf"],
                         env=env, stdin=slave, stdout=slave, stderr=slave)
    try:
        os.write(master, b"example.org\n\non0test\n3\n")
        out = b""
        while b"password (hidden)" not in out:
            assert select.select([master], [], [], 3)[0], out
            out += os.read(master, 2048)
        assert not termios.tcgetattr(slave)[3] & termios.ECHO
        p.send_signal(signal.SIGINT)
        assert p.wait(timeout=3) == -signal.SIGINT
        assert termios.tcgetattr(slave)[3] & termios.ECHO
        assert not (tmp / "interrupted.conf").exists()
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
        os.close(slave)
        os.close(master)


with tempfile.TemporaryDirectory() as directory:
    tmp = Path(directory)
    env = dict(os.environ, HOME=directory, XDG_CONFIG_HOME=str(tmp / "config"))
    cfg = tmp / "config" / "tx-mon.conf"
    setup("example.org\n", status=1)
    assert not cfg.exists()
    out = setup('https://bad\nexample.org\n70000\n5301\nbad/call\non0foo-m\n3\n\n pass # "word" \n')
    assert "1 to 65535" in out and "password is required" in out and "word\"" not in out
    assert cfg.stat().st_mode & 0o777 == 0o600 and cfg.parent.stat().st_mode & 0o777 == 0o700
    saved = cfg.read_text()
    assert 'callsign = "ON0FOO-M"' in saved and "port = 5301" in saved
    assert 'auth_key = " pass # ""word"" "' in saved and "protocol = 2" in saved
    out = setup("\n" * 5)
    assert "Enter to keep" in out and "pass #" not in out and "Replace" not in out
    setup("\n\n\n\nnew password\nn\n", status=1)
    assert cfg.read_text() == saved
    setup("\n\n\n\nnew password\ny\n")
    assert 'auth_key = "new password"' in cfg.read_text()
    other = tmp / "custom.conf"
    setup("srv:example.org\n\non0bar\npassword\nsecret\n\n\n", other)
    assert 'domain = "example.org"' in other.read_text()
    assert str(tmp / ".local/state/tx-mon/ON0BAR") in other.read_text()
    assert "protocol = 3" in other.read_text()
    interrupt_password()
    print("PASS  setup defaults, validation, private files, password hiding, editing and cancellation")
