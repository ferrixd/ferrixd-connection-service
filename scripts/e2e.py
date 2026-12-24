#!/usr/bin/env python3
"""Have a real ferrixd report to a real directory service.

    e2e.py --ferrixd path/to/ferrixd --directory target/release/ferrixd-directory

Listing over TLS with verification and review, heartbeat, statistics, and
removal. ferrixd sends its first report after 30 seconds to 5 minutes, so this
takes some minutes. Needs Python 3.11 and nothing else.
"""

from __future__ import annotations

import argparse
import json
import re
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

FIRST_REPORT = 5 * 60 + 30


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(what: str, probe, seconds: float):
    """The first true result of `probe`."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if result := probe():
            print(f"ok: {what}", flush=True)
            return result
        time.sleep(0.5)
    raise SystemExit(f"timed out waiting for: {what}")


def listens(port: int) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), 1).close()
        return True
    except OSError:
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ferrixd", required=True, type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--directory", required=True, type=lambda p: Path(p).resolve(strict=True))
    args = parser.parse_args()
    # A short name: the path of a socket may not be long.
    with tempfile.TemporaryDirectory(prefix="fxd-") as tmp:
        run(args.ferrixd, args.directory, Path(tmp))


def run(ferrixd: Path, directory: Path, work: Path) -> None:
    web, irc = free_port(), free_port()
    address = f"irc.example.org:{irc}"
    (work / "directory.toml").write_text(f"""
public_url = "http://127.0.0.1:{web}/list"
bind = "127.0.0.1:{web}"
database = "{work}/directory.sqlite3"
operator = "Test"
contact = "nobody"
[verify]
hosts = {{ "irc.example.org" = "127.0.0.1" }}
""")
    settings = f"""
[server]
name = "irc.test"
network = "Test"
tls_bind = "127.0.0.1:{irc}"
[tls]
self_signed_dev = true
[control]
socket = "{work}/ctl"
[reporting]
url = "http://127.0.0.1:{web}/list/"
state_file = "{work}/reporting.json"
[reporting.heartbeat]
enabled = true
[reporting.listing]
enabled = true
name = "Test <Net>"
description = "Only a test"
address = "{address}"
tags = ["test"]
"""
    (work / "ferrixd.toml").write_text(settings)

    def tool(*arguments: str) -> str:
        command = [str(directory), "--config", str(work / "directory.toml"), *arguments]
        return subprocess.run(command, check=True, capture_output=True, text=True).stdout

    def ctl(*arguments: str) -> str:
        command = [str(ferrixd), "ctl", "--socket", str(work / "ctl"), "--json", *arguments]
        return subprocess.run(command, check=True, capture_output=True, text=True).stdout

    def get(path: str) -> str:
        with urllib.request.urlopen(f"http://127.0.0.1:{web}/list{path}", timeout=5) as response:
            return response.read().decode()

    def heartbeats() -> list[str]:
        with sqlite3.connect(work / "directory.sqlite3") as db:
            return [row[0] for row in db.execute("SELECT body FROM heartbeats")]

    logs = [(work / "directory.log").open("w"), (work / "ferrixd.log").open("w")]
    processes: list[subprocess.Popen] = []
    try:
        for command, log in (
            ([str(directory), "--config", str(work / "directory.toml"), "run"], logs[0]),
            ([str(ferrixd), "run", "--config", str(work / "ferrixd.toml")], logs[1]),
        ):
            processes.append(subprocess.Popen(command, cwd=work, stdout=log, stderr=log))
        wait_for("both run", lambda: listens(web) and listens(irc), 20)
        # The checks run at once after the report, over TLS with the
        # certificate that ferrixd signed itself.
        shown = wait_for("the listing is verified", lambda: re.search(r"verified +0 h", tool("list")), FIRST_REPORT)
        instance, version = re.search(r"^(\w{32})\n  version +(\w+)", tool("list", "--pending"), re.M).groups()
        assert shown and json.loads(get("/v1/listings")) == {"listings": []}, "shown before the review"
        tool("approve", instance, "--version", version)
        (listing,) = json.loads(get("/v1/listings"))["listings"]
        assert (listing["address"], listing["tags"]) == (address, ["test"]), listing
        assert listing["trusted_certificate"] is False, listing
        page = get("/")
        assert "Test &lt;Net&gt;" in page and "will not trust the certificate" in page, page
        print("ok: the listing is public after the review", flush=True)

        (beat,) = wait_for("the heartbeat arrived", heartbeats, FIRST_REPORT)
        assert json.loads(beat)["users"] == "0", beat
        status = json.loads(ctl("reporting", "status"))
        assert status["heartbeat"]["last_error"] is None and status["listing"]["last_error"] is None, status
        assert "fewer than 5" in get("/stats")

        (work / "ferrixd.toml").write_text(settings.replace("[reporting.listing]\nenabled = true", "[reporting.listing]\nenabled = false"))
        ctl("rehash")
        ctl("reporting", "delist")
        assert json.loads(get("/v1/listings")) == {"listings": []} and tool("list") == "", "still there"
        print("ok: delisted", flush=True)
    except BaseException:
        for name in ("directory.log", "ferrixd.log"):
            print(f"--- {name}\n{(work / name).read_text()[-4000:]}")
        raise
    finally:
        for process in processes:
            process.terminate()
        for process in processes:
            process.wait(20)
        for log in logs:
            log.close()


if __name__ == "__main__":
    main()
