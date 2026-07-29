#!/usr/bin/env python3
"""Loopback integration test for the Lighthouse 96 feasibility proxy."""

from __future__ import annotations

import functools
import base64
import http.server
import pathlib
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse


ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXTURE = (ROOT / "tests" / "fixtures" / "hello.txt").read_bytes()


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        del format, args


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def wait_listening(port: int, process: subprocess.Popen[bytes]) -> None:
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            stderr = process.stderr.read().decode("utf-8", "replace")
            raise AssertionError(f"proxy exited during startup: {stderr}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.02)
    raise AssertionError("proxy did not start listening within five seconds")


def proxy_request(
    port: int,
    target: str,
    host: str | None = None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[str, bytes]:
    if host is None:
        authority = target.removeprefix("http://").split("/", 1)[0]
        host = authority
    request_text = (
        f"GET {target} HTTP/1.0\r\n"
        f"Host: {host}\r\n"
        "User-Agent: lighthouse96-integration\r\n"
    )
    for name, value in (extra_headers or {}).items():
        request_text += f"{name}: {value}\r\n"
    request = (request_text + "\r\n").encode("ascii")
    chunks: list[bytes] = []
    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as client:
        client.sendall(request)
        client.shutdown(socket.SHUT_WR)
        while True:
            chunk = client.recv(8192)
            if not chunk:
                break
            chunks.append(chunk)
    response = b"".join(chunks)
    header, separator, body = response.partition(b"\r\n\r\n")
    assert separator, response
    return header.decode("iso-8859-1"), body


def start_proxy(binary: pathlib.Path, port: int, cache: pathlib.Path) -> subprocess.Popen[bytes]:
    process = subprocess.Popen(
        [
            str(binary),
            "--listen",
            "127.0.0.1",
            "--port",
            str(port),
            "--cache",
            str(cache),
            "--state",
            str(cache.parent / "state"),
            "--portal-host",
            "lighthouse.cwinf.top",
            "--capacity",
            str(16 * 1024 * 1024),
            "--max-object",
            str(1024 * 1024),
            "--ttl",
            "3600",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    wait_listening(port, process)
    return process


def stop_proxy(process: subprocess.Popen[bytes]) -> None:
    process.send_signal(signal.SIGTERM)
    try:
        process.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3.0)
        raise AssertionError("proxy did not stop after SIGTERM")
    if process.returncode != 0:
        stderr = process.stderr.read().decode("utf-8", "replace")
        raise AssertionError(
            f"proxy exited with {process.returncode}: {stderr}"
        )


def main() -> int:
    binary = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "build/lighthouse96")
    binary = binary.resolve()
    origin_port = free_port()
    proxy_port = free_port()
    handler = functools.partial(QuietHandler, directory=str(ROOT / "tests" / "fixtures"))
    origin = http.server.ThreadingHTTPServer(("127.0.0.1", origin_port), handler)
    origin_thread = threading.Thread(target=origin.serve_forever, daemon=True)

    with tempfile.TemporaryDirectory(prefix="lighthouse96-integration-") as temp:
        cache = pathlib.Path(temp) / "cache"
        state = pathlib.Path(temp) / "state"
        password_file = pathlib.Path(temp) / "password.txt"
        password_file.write_text("beacon-lamp\n", encoding="ascii")
        subprocess.run(
            [
                str(binary),
                "useradd",
                "--state",
                str(state),
                "--username",
                "demo",
                "--password-file",
                str(password_file),
                "--admin",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        subprocess.run(
            [
                str(binary),
                "mail-import",
                "--state",
                str(state),
                "--username",
                "demo",
                "--file",
                str(ROOT / "tests" / "fixtures" / "demo.eml"),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        basic = base64.b64encode(b"demo:beacon-lamp").decode("ascii")
        auth = {"Authorization": f"Basic {basic}"}
        origin_thread.start()
        proxy = start_proxy(binary, proxy_port, cache)
        target = f"http://127.0.0.1:{origin_port}/hello.txt"
        try:
            cold_header, cold_body = proxy_request(proxy_port, target)
            assert cold_body == FIXTURE
            assert "X-Lighthouse-Cache: MISS" in cold_header

            hot_header, hot_body = proxy_request(proxy_port, target)
            assert hot_body == FIXTURE
            assert "X-Lighthouse-Cache: HIT" in hot_header

            home_header, home_body = proxy_request(
                proxy_port, "http://lighthouse.local/", "lighthouse.local"
            )
            assert home_header.startswith("HTTP/1.0 200 ")
            assert b"<!DOCTYPE HTML PUBLIC" in home_body
            assert b"LIGHTHOUSE 96" in home_body

            domain_header, domain_body = proxy_request(
                proxy_port,
                "http://lighthouse.cwinf.top/",
                "lighthouse.cwinf.top",
            )
            assert domain_header.startswith("HTTP/1.0 200 ")
            assert b"LIGHTHOUSE 96" in domain_body

            search_header, search_body = proxy_request(
                proxy_port,
                "http://lighthouse.local/search?q=systems",
                "lighthouse.local",
            )
            assert search_header.startswith("HTTP/1.0 200 ")
            assert b"Unified search" in search_body

            indexed_header, indexed_body = proxy_request(
                proxy_port,
                "http://lighthouse.local/search?q=origin",
                "lighthouse.local",
                auth,
            )
            assert indexed_header.startswith("HTTP/1.0 200 ")
            assert b"hello.txt" in indexed_body
            assert b"text" in indexed_body

            private_header, _ = proxy_request(
                proxy_port, "http://lighthouse.local/mail", "lighthouse.local"
            )
            assert private_header.startswith("HTTP/1.0 401 ")

            mail_header, mail_body = proxy_request(
                proxy_port,
                "http://lighthouse.local/mail",
                "lighthouse.local",
                auth,
            )
            assert mail_header.startswith("HTTP/1.0 200 ")
            assert b"Lighthouse cache recovery notes" in mail_body

            quoted_target = urllib.parse.quote(target, safe="")
            watch_header, watch_body = proxy_request(
                proxy_port,
                "http://lighthouse.local/subscriptions/add"
                f"?url={quoted_target}&interval=daily",
                "lighthouse.local",
                auth,
            )
            assert watch_header.startswith("HTTP/1.0 200 ")
            assert b"Subscription added" in watch_body
            assert b"hello.txt" in watch_body

            pack_header, pack_body = proxy_request(
                proxy_port,
                "http://lighthouse.local/packs?q=origin",
                "lighthouse.local",
                auth,
            )
            assert pack_header.startswith("HTTP/1.0 200 ")
            assert b"The pack is ready" in pack_body
            assert (state / "packs" / "demo" / "index.html").is_file()

            admin_header, admin_body = proxy_request(
                proxy_port,
                "http://lighthouse.local/admin",
                "lighthouse.local",
                auth,
            )
            assert admin_header.startswith("HTTP/1.0 200 ")
            assert b"Indexed documents" in admin_body
        finally:
            origin.shutdown()
            origin.server_close()
            origin_thread.join(timeout=3.0)
            stop_proxy(proxy)

        # Reopen the same cache with the origin unavailable. This exercises
        # persistent recovery as well as the central "disconnect and read"
        # product promise.
        proxy = start_proxy(binary, proxy_port, cache)
        try:
            offline_header, offline_body = proxy_request(proxy_port, target)
            assert offline_body == FIXTURE
            assert "X-Lighthouse-Cache: HIT" in offline_header
        finally:
            stop_proxy(proxy)

    print("proxy integration: cold MISS, hot HIT, restart/offline HIT: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
