#!/usr/bin/env python3
"""Opens the interactive app in a pseudo-terminal, as a user at a terminal does.

Usage: python3 scripts/release-app-test.py <hunterkai command>

Waits for the first screen of the setup, skips the setup, types /exit and expects the app to end
with exit code 0. It needs a system with pseudo-terminals (Linux or macOS) and only the standard
library. Node.js has no pseudo-terminal of its own, which is why this test is in Python.
"""

import fcntl
import os
import pty
import re
import select
import signal
import struct
import sys
import termios
import time

LIMIT_SECONDS = 45
CONTROL_SEQUENCE = re.compile(rb"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-_])")


class App:
    """The app on the other side of a pseudo-terminal of 100 columns and 30 rows."""

    def __init__(self, command):
        self.output = b""
        self.deadline = time.monotonic() + LIMIT_SECONDS
        self.pid, self.terminal = pty.fork()
        if self.pid == 0:
            env = {k: v for k, v in os.environ.items() if k not in ("CI", "NO_COLOR")}
            env["TERM"] = "xterm-256color"
            os.execvpe(command, [command], env)
        fcntl.ioctl(self.terminal, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))

    def read(self):
        """Read what the app wrote, for up to half a second. False when it closed its terminal."""
        if select.select([self.terminal], [], [], 0.5)[0]:
            try:
                data = os.read(self.terminal, 65536)
            except OSError:  # Linux reports a closed terminal as an input error.
                return False
            self.output += data
            return bool(data)
        return True

    def screen(self):
        """Everything the app wrote, without control sequences and with single spaces."""
        return " ".join(CONTROL_SEQUENCE.sub(b" ", self.output).decode("utf-8", "replace").split())

    def wait_for(self, text):
        """Wait until the app has written `text` since the last call."""
        while text not in self.screen():
            if time.monotonic() > self.deadline or not self.read():
                sys.exit(f"the app did not show {text!r}; it wrote:\n{self.screen()[-2000:]}")
        self.output = b""

    def type(self, keys):
        os.write(self.terminal, keys)

    def exit_code(self):
        """Wait for the app to end and return its exit code."""
        while True:
            open_terminal = self.read()
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid != 0:
                return os.waitstatus_to_exitcode(status)
            if time.monotonic() > self.deadline:
                os.kill(self.pid, signal.SIGKILL)
                sys.exit(f"the app did not end; it wrote:\n{self.screen()[-2000:]}")
            if not open_terminal:
                time.sleep(0.1)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: release-app-test.py <hunterkai command>")
    app = App(sys.argv[1])
    app.wait_for("Welcome to HunterKai")
    app.type(b"\x1b")
    app.wait_for("/ for commands")
    # Enter only once the text is on the screen. The app takes an Enter that arrives together with
    # text for a part of pasted text, and it reads both at once when it is behind with drawing.
    app.type(b"/exit")
    app.wait_for("> /exit")
    app.type(b"\r")
    code = app.exit_code()
    if code != 0:
        sys.exit(f"the app ended with exit code {code}; it wrote:\n{app.screen()[-2000:]}")
    print("the app opened, skipped the setup and ended with exit code 0")


if __name__ == "__main__":
    main()
