import gzip
import hmac
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar
from urllib.parse import urlsplit

import pytest

from visualping_crawler.browser import PlaywrightBrowser
from visualping_crawler.crawl import run_crawl
from visualping_crawler.models import BasicAuthCredentials, CrawlerConfig, CrawlLimits
from visualping_crawler.policy import normalize_url
from visualping_crawler.store import write_results


def _synthetic_match(index: int) -> bytes:
    return b"VISUAL" + b"PING{" + f"{index:016x}".encode() + b"}"


@contextmanager
def _serve(handler: type[BaseHTTPRequestHandler]):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


class _SilentHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        pass


class _SentinelHandler(_SilentHandler):
    hits: ClassVar[int] = 0

    def do_GET(self) -> None:
        type(self).hits += 1
        self.send_response(204)
        self.end_headers()


class _AuthorizedHandler(_SilentHandler):
    expected_authorization: ClassVar[str]
    second_origin: ClassVar[str]
    auth_results: ClassVar[list[tuple[str, bool, bool]]] = []

    def do_GET(self) -> None:
        supplied = self.headers.get("Authorization", "")
        type(self).auth_results.append(
            (
                self.path,
                bool(supplied),
                hmac.compare_digest(supplied, self.expected_authorization),
            )
        )
        if self.path == "/":
            body = (
                b"<html><body><img src='/resource.bin'><a href='/next'>next</a>"
                b"<img src='/compressed'><img src='/chunked'>"
                b"<link rel='stylesheet' href='/style.css'>"
                b"<iframe src='/redirect'></iframe>"
                b"<button onclick=\"location.href='/action'\">continue</button>"
                b"<div id='dynamic' style='cursor:pointer'>open</div>"
                b"<script>document.getElementById('dynamic').addEventListener('click',"
                b"()=>location.href='/dynamic')</script>"
                + f"<img src='{self.second_origin}/blocked'>".encode()
                + b"</body></html>"
            )
            content_type = "text/html"
        elif self.path == "/resource.bin":
            body = b"".join(_synthetic_match(index) for index in range(4))
            content_type = "application/octet-stream"
        elif self.path == "/compressed":
            body = gzip.compress(_synthetic_match(0))
            content_type = "application/octet-stream"
        elif self.path == "/chunked":
            value = _synthetic_match(1)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for chunk in (value[:9], value[9:17], value[17:]):
                self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
            return
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/final")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        elif self.path == "/final":
            body = b"final"
            content_type = "text/html"
        elif self.path == "/next":
            body = b"next" + _synthetic_match(6)
            content_type = "text/html"
        elif self.path == "/action":
            body = b"".join(_synthetic_match(index) for index in range(4, 6))
            content_type = "text/html"
        elif self.path == "/dynamic":
            body = (
                b"<html><body><div id='result'></div><script>"
                b"const prefix='VISUALPING{00000000';const suffix='00000007}';"
                b"document.getElementById('result').textContent=prefix+suffix;"
                b"</script></body></html>"
            )
            content_type = "text/html"
        elif self.path == "/style.css":
            body = b"body{}/*# sourceMappingURL=/style.map */"
            content_type = "text/css"
        elif self.path == "/style.map":
            body = _synthetic_match(0)
            content_type = "application/json"
        elif self.path == "/linked.bin":
            body = _synthetic_match(1)
            content_type = "application/octet-stream"
        else:
            body = b"not found"
            content_type = "text/plain"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        if self.path == "/next":
            self.send_header("Link", "</linked.bin>; rel=alternate")
        if self.path == "/compressed":
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.mark.integration
def test_int_002_003_006_local_browser_auth_scope_and_scanning(tmp_path: Path) -> None:
    import base64

    username = "local-user"
    password = "local-password"
    expected = "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()
    _SentinelHandler.hits = 0
    _AuthorizedHandler.auth_results = []
    with _serve(_SentinelHandler) as sentinel:
        sentinel_port = sentinel.server_address[1]
        _AuthorizedHandler.second_origin = f"http://127.0.0.1:{sentinel_port}"
        _AuthorizedHandler.expected_authorization = expected
        with _serve(_AuthorizedHandler) as authorized:
            authorized_port = authorized.server_address[1]
            start = normalize_url(f"http://127.0.0.1:{authorized_port}/")
            config = CrawlerConfig(
                start,
                BasicAuthCredentials(username, password),
                tmp_path / ".crawler-results/results.txt",
                CrawlLimits(settle_timeout_ms=50),
                allow_http=True,
                allow_private_addresses=True,
            )
            with PlaywrightBrowser(config) as browser:
                result = run_crawl(config, browser)
            write_results(config.output_path, result.artifact["tokens"])

    observed_paths = [path for path, _, _ in _AuthorizedHandler.auth_results]
    assert result.artifact["attempts"]
    assert all(item["outcome"] == "observed" for item in result.artifact["attempts"])
    assert {
        "/",
        "/resource.bin",
        "/compressed",
        "/chunked",
        "/action",
        "/dynamic",
        "/style.css",
        "/style.map",
        "/next",
    } <= set(observed_paths)
    response_summary = [
        (urlsplit(str(item["url"])).path, item["byte_count"], item["inspected"])
        for item in result.artifact["responses"]
    ]
    expected_resource_bytes = len(b"".join(_synthetic_match(index) for index in range(4)))
    expected_action_bytes = len(b"".join(_synthetic_match(index) for index in range(4, 6)))
    assert ("/resource.bin", expected_resource_bytes, True) in response_summary
    assert ("/action", expected_action_bytes, True) in response_summary
    assert ("/compressed", len(_synthetic_match(0)), True) in response_summary
    assert ("/chunked", len(_synthetic_match(1)), True) in response_summary
    assert all(inspected for _, _, inspected in response_summary)
    assert len(result.artifact["actions"]) == 2
    assert all(item["outcome"] == "replayed" for item in result.artifact["actions"])
    assert result.artifact["redirects"]
    assert {
        (
            urlsplit(str(redirect["source_url"])).path,
            urlsplit(str(redirect["target_url"])).path,
        )
        for redirect in result.artifact["redirects"]
    } == {("/redirect", "/final")}
    assert result.token_count == 8
    assert result.pending_count == 0
    assert result.gap_count == 0
    assert result.all_work_terminal
    assert result.all_responses_inspected
    assert _AuthorizedHandler.auth_results
    failures = [
        (path, present) for path, present, auth_ok in _AuthorizedHandler.auth_results if not auth_ok
    ]
    assert failures == []
    assert _SentinelHandler.hits == 0
    assert config.output_path.stat().st_mode & 0o777 == 0o600
    assert len(config.output_path.read_text(encoding="ascii").splitlines()) == 8
