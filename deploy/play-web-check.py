#!/usr/bin/env python3
"""Standalone VPS check, outside the MDM container. Never exports browser state."""
import os
from html.parser import HTMLParser
from pathlib import Path
import shutil
import subprocess
import sys

LIBRARY = "https://play.google.com/library/devices"


class LibraryPage(HTMLParser):
    """Ignore scripts, hidden bootstrap data, metadata and link destinations."""

    def __init__(self):
        super().__init__()
        self.body = False
        self.skip = 0
        self.lenovo = False
        self.signin = False

    def handle_starttag(self, tag, attrs):
        if tag == "body":
            self.body = True
        if tag in ("script", "style", "noscript", "template"):
            self.skip += 1
        if tag == "input" and dict(attrs).get("name") in ("identifier", "Passwd"):
            self.signin = True

    def handle_endtag(self, tag):
        if tag == "body":
            self.body = False
        if tag in ("script", "style", "noscript", "template"):
            self.skip = max(0, self.skip - 1)

    def handle_data(self, text):
        if self.body and not self.skip and "TB336FU" in text:
            self.lenovo = True


def main():
    if sys.argv[1:] not in (["connect"], ["check"]):
        sys.exit("Usage: python3 play-web-check.py connect|check")
    if os.getuid() == 0:
        sys.exit("Use a dedicated non-root Linux account.")
    chrome = shutil.which("google-chrome") or shutil.which("chromium")
    if not chrome:
        sys.exit("Install Chrome or Chromium on the VPS host first.")
    os.umask(0o077)
    profile = Path.home() / ".kids-mdm-play-check"
    profile.mkdir(mode=0o700, exist_ok=True)
    if profile.is_symlink() or profile.stat().st_uid != os.getuid() or profile.stat().st_mode & 0o077:
        sys.exit("A private, owner-only test profile is required.")
    if os.path.lexists(profile / "SingletonLock"):
        sys.exit("Close the dedicated browser before checking the session.")
    cmd = [chrome, f"--user-data-dir={profile}", "--no-first-run",
           "--no-default-browser-check", "--disable-sync"]
    if sys.argv[1] == "connect":
        if not (os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY")):
            sys.exit("Use the VPS desktop or SSH with X11 forwarding for initial sign-in.")
        print("Sign in directly on Google, verify the Lenovo in Devices, then quit this Chrome window.", flush=True)
        result = subprocess.run(cmd + [LIBRARY], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if result.returncode:
            sys.exit("Chrome did not exit normally. Check desktop and sandbox availability.")
    # Launch a separate browser process after the interactive one exits.
    # Never copy the profile, log the page, or send credentials to the MDM.
    try:
        result = subprocess.run(
            cmd + ["--headless", "--dump-dom", "--virtual-time-budget=8000", LIBRARY],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=35,
        )
    except subprocess.TimeoutExpired:
        sys.exit("Device page timed out; session unverified.")
    if result.returncode:
        sys.exit("Browser check failed. Confirm the test window is closed.")
    page = LibraryPage()
    page.feed(result.stdout.decode("utf-8", errors="replace"))
    if page.signin:
        sys.exit("Google requested sign-in again. No reusable session confirmed.")
    if not page.lenovo:
        sys.exit("Lenovo model not found in the device page. Session unverified.")
    print("Lenovo TB336FU found after browser restart. Browser discovery only; no install submitted.")


if __name__ == "__main__":
    main()
