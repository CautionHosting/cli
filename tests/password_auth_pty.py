#!/usr/bin/env python3
"""Exercise native account-password no-echo input with an isolated terminal."""
import errno
import os
import pty
import select
import signal
import subprocess
import sys
import termios
import time

binary = os.path.abspath(sys.argv[1])
driver = "auth::password::tests::terminal_driver"
secret = b"unique account phrase"
scenarios = ("register", "login", "legacy", "mismatch", "ctrl_c", "eof", "recovery", "mutation", "register_sigint", "confirm_sigint", "login_sigint", "mutation_sigint", "recovery_sigint")

for scenario in scenarios:
    stdout_read, stdout_write = os.pipe()
    pid, fd = pty.fork()
    if pid == 0:
        os.close(stdout_read)
        os.dup2(stdout_write, 1)
        os.close(stdout_write)
        os.environ["CAUTION_PASSWORD_AUTH_TEST"] = scenario
        os.execv(binary, [binary, driver, "--exact", "--ignored", "--nocapture"])
    os.close(stdout_write)
    original = termios.tcgetattr(fd)
    output = bytearray()
    prompts = 0
    deadline = time.monotonic() + 12
    try:
        while time.monotonic() < deadline:
            if select.select([fd], [], [], 0.05)[0]:
                try:
                    chunk = os.read(fd, 8192)
                except OSError as error:
                    if error.errno == errno.EIO:
                        break
                    raise
                if not chunk:
                    break
                output.extend(chunk)
            if scenario.startswith("login") or scenario == "legacy":
                first = b"leave blank if not enrolled): "
            elif scenario.startswith("mutation"):
                first = b"Account password (not your key PIN): "
            else:
                first = b"Account password: "
            if scenario.startswith("recovery") and prompts == 0 and b"Type 'saved'" in output:
                if scenario.endswith("_sigint"):
                    os.kill(pid, signal.SIGINT)
                else:
                    os.write(fd, b"saved\n")
                prompts += 1
            if not scenario.startswith("recovery") and prompts == 0 and first in output:
                assert not termios.tcgetattr(fd)[3] & termios.ECHO, output
                if scenario.endswith("_sigint") and scenario != "confirm_sigint":
                    os.write(fd, b"private")
                    # A real process signal, not a typed control character.
                    os.kill(pid, signal.SIGINT)
                else:
                    typed = {"legacy": b"\n", "ctrl_c": b"private\x03", "eof": b"\x04"}.get(scenario, secret + b"\n")
                    os.write(fd, typed)
                prompts += 1
            if prompts == 1 and b"Confirm account password: " in output:
                assert not termios.tcgetattr(fd)[3] & termios.ECHO, output
                if scenario == "confirm_sigint":
                    os.write(fd, b"private")
                    os.kill(pid, signal.SIGINT)
                else:
                    os.write(fd, b"different phrase\n" if scenario == "mismatch" else secret + b"\n")
                prompts += 1
        else:
            raise AssertionError("password input hung: " + scenario)
        restored = termios.tcgetattr(fd)
        _, status = os.waitpid(pid, 0)
        pid = None
        stdout = os.read(stdout_read, 65536)
        assert secret not in stdout and b"ab12-34cd" not in stdout, stdout
        if scenario.startswith("recovery"):
            assert output.count(b"ab12-34cd") == 1, output
        success = scenario in ("register", "login", "legacy", "recovery", "mutation")
        assert os.waitstatus_to_exitcode(status) == (0 if success else 1), output
        assert b"terminal restored" in output, output
        assert secret not in output and b"different phrase" not in output and b"private" not in output, output
        assert original == restored, "terminal attributes not restored: " + scenario
        assert prompts == (2 if scenario in ("register", "mismatch", "confirm_sigint") else 1), output
        print(scenario + ": no echo, correct outcome, terminal restored")
    finally:
        if pid is not None:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        termios.tcsetattr(fd, termios.TCSANOW, original)
        os.close(fd)
        os.close(stdout_read)

# Refuse both fully headless calls and interactive stdin with redirected stderr.
for scenario in ("register", "recovery", "mutation"):
    for tty_stdin in (False, True):
        master, slave = pty.openpty()
        try:
            env = dict(os.environ, CAUTION_PASSWORD_AUTH_TEST=scenario)
            result = subprocess.run(
                [binary, driver, "--exact", "--ignored", "--nocapture"],
                stdin=slave if tty_stdin else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                timeout=10,
            )
            assert result.returncode == 1, result
            assert b"Choose an account password" not in result.stderr, result
            assert b"Account password:" not in result.stderr, result
            assert b"RECOVERY CODES" not in result.stdout + result.stderr, result
            assert b"ab12-34cd" not in result.stdout + result.stderr, result
        finally:
            os.close(master)
            os.close(slave)
    print("redirected " + scenario + ": refused before collecting or displaying secrets")
