#!/usr/bin/env python3
"""Isolated full SSH/PGP add/remove flows with real hidden password input."""
import base64
import errno
import os
import pty
import select
import signal
import sys
import termios
import time

binary = os.path.abspath(sys.argv[1])
driver = "auth::key_password::tests::terminal_command_driver"
secret = "  e\u0301 independent 密碼  ".encode()
for operation in ("ssh_add", "ssh_remove", "pgp_add", "pgp_remove"):
    for mode in ("native", "qr", "qr_reject", "cancel"):
        scenario = operation + ":" + mode
        stdout_read, stdout_write = os.pipe()
        pid, fd = pty.fork()
        if pid == 0:
            os.close(stdout_read)
            os.dup2(stdout_write, 1)
            os.close(stdout_write)
            os.environ["CAUTION_KEY_PASSWORD_TEST"] = scenario
            os.execv(binary, [binary, driver, "--exact", "--ignored", "--nocapture"])
        os.close(stdout_write)
        original = termios.tcgetattr(fd)
        output = bytearray()
        prompted = False
        deadline = time.monotonic() + 15
        try:
            while time.monotonic() < deadline:
                if select.select([fd], [], [], 0.05)[0]:
                    try:
                        chunk = os.read(fd, 65536)
                    except OSError as error:
                        if error.errno == errno.EIO:
                            break
                        raise
                    if not chunk:
                        break
                    output.extend(chunk)
                if not prompted and b"Account password (not your key PIN): " in output:
                    assert not termios.tcgetattr(fd)[3] & termios.ECHO, output
                    # This prompt must precede both native and QR challenges.
                    assert b"Requesting FIDO2" not in output, output
                    assert b"Starting QR code" not in output, output
                    if mode == "cancel":
                        os.write(fd, b"private")
                        os.kill(pid, signal.SIGINT)
                    else:
                        os.write(fd, secret + b"\n")
                    prompted = True
            else:
                raise AssertionError("command hung: " + scenario)
            restored = termios.tcgetattr(fd)
            _, status = os.waitpid(pid, 0)
            pid = None
            stdout = os.read(stdout_read, 65536)
            assert os.waitstatus_to_exitcode(status) == 0, (scenario, output, stdout)
            assert prompted, (scenario, output)
            assert b"command checked; terminal restored" in output, (scenario, output)
            assert secret not in output + stdout, (scenario, output)
            assert base64.b64encode(secret) not in output + stdout, (scenario, output)
            assert b"private" not in output + stdout, (scenario, output)
            assert original == restored, "terminal attributes not restored: " + scenario
            print(scenario + ": command path, ordering, no echo, no replay, terminal restored")
        finally:
            if pid is not None:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
            termios.tcsetattr(fd, termios.TCSANOW, original)
            os.close(fd)
            os.close(stdout_read)
