from pathlib import Path
from types import SimpleNamespace

import pytest

import visualping_crawler.browser as browser_module
from visualping_crawler.browser import (
    BrowserOperationError,
    PlaywrightBrowser,
    _resolved_addresses_are_allowed,
)
from visualping_crawler.models import BasicAuthCredentials, CrawlerConfig, CrawlLimits
from visualping_crawler.policy import normalize_url


def _config(tmp_path: Path, **limits: int) -> CrawlerConfig:
    return CrawlerConfig(
        normalize_url("https://example.invalid/"),
        BasicAuthCredentials("synthetic-user", "synthetic-password"),
        tmp_path / ".crawler-results/results.txt",
        CrawlLimits(**limits),
        allow_private_addresses=True,
    )


class FakeResponse:
    def __init__(
        self,
        *,
        body: bytes = b"ok",
        headers: dict[str, str] | None = None,
        raises: bool = False,
        status: int = 200,
    ) -> None:
        self.status = status
        self.headers = headers if headers is not None else {"content-length": str(len(body))}
        self._body = body
        self._raises = raises

    def body(self) -> bytes:
        if self._raises:
            raise RuntimeError("synthetic body failure")
        return self._body


class FakeRequest:
    def __init__(self, url: str, method: str = "GET") -> None:
        self.url = url
        self.method = method
        self.headers = {"Authorization": "page-value", "Accept": "text/html"}
        self.resource_type = "document"


class FakeRoute:
    def __init__(
        self,
        request: FakeRequest,
        *,
        fetch_error: bool = False,
        responses: list[FakeResponse] | None = None,
    ) -> None:
        self.request = request
        self.fetch_error = fetch_error
        self.aborted: str | None = None
        self.fulfilled: object | None = None
        self.fetch_headers: dict[str, str] = {}
        self.responses = responses or [FakeResponse()]
        self.fetch_urls: list[str] = []
        self.continued = False

    def abort(self, reason: str) -> None:
        self.aborted = reason

    def fetch(self, **kwargs: object) -> FakeResponse:
        if self.fetch_error:
            raise RuntimeError("synthetic transport failure")
        self.fetch_headers = dict(kwargs["headers"])  # type: ignore[arg-type]
        self.fetch_urls.append(str(kwargs.get("url", self.request.url)))
        return self.responses.pop(0)

    def fulfill(self, *, response: object) -> None:
        self.fulfilled = response

    def continue_(self, *, headers: dict[str, str]) -> None:
        if self.fetch_error:
            raise RuntimeError("synthetic transport failure")
        self.fetch_headers = headers
        self.continued = True


def test_unit_request_001_route_authenticates_only_allowed_requests(tmp_path: Path) -> None:
    browser = PlaywrightBrowser(_config(tmp_path, max_edges=2))
    browser._active_responses = []
    allowed = FakeRoute(FakeRequest("https://example.invalid/path"))
    browser._route_request(allowed)
    assert allowed.fulfilled is not None
    assert allowed.fetch_headers["Authorization"] != "page-value"
    assert len(browser._active_responses) == 1

    denied = FakeRoute(FakeRequest("https://other.invalid/path"))
    browser._route_request(denied)
    assert denied.aborted == "blockedbyclient"
    assert denied.fetch_headers == {}

    limited = FakeRoute(FakeRequest("https://example.invalid/late"))
    browser._route_request(limited)
    assert limited.aborted == "blockedbyclient"
    assert browser._blocked[-1][1] == "request_limit"


def test_unit_request_002_invalid_method_and_transport_fail_closed(tmp_path: Path) -> None:
    browser = PlaywrightBrowser(_config(tmp_path))
    unsafe = FakeRoute(FakeRequest("https://example.invalid/", "POST"))
    browser._route_request(unsafe)
    assert unsafe.aborted == "blockedbyclient"

    malformed = FakeRoute(FakeRequest("not a url"))
    browser._route_request(malformed)
    assert malformed.aborted == "blockedbyclient"

    failed = FakeRoute(FakeRequest("https://example.invalid/"), fetch_error=True)
    browser._route_request(failed)
    assert failed.aborted == "failed"
    assert browser._blocked[-1][1] == "transport_failure"


def test_unit_redirect_001_each_allowed_hop_is_fetched_with_auth(tmp_path: Path) -> None:
    browser = PlaywrightBrowser(_config(tmp_path))
    first = FakeRoute(FakeRequest("https://example.invalid/start"))
    second = FakeRoute(FakeRequest("https://example.invalid/final"))
    browser._route_request(first)
    browser._route_request(second)
    assert first.fulfilled is not None and second.fulfilled is not None
    assert "Authorization" in first.fetch_headers
    assert "Authorization" in second.fetch_headers


def test_unit_redirect_002_allowed_chain_is_captured_and_fulfilled(tmp_path: Path) -> None:
    browser = PlaywrightBrowser(_config(tmp_path))
    browser._active_responses = []
    route = FakeRoute(
        FakeRequest("https://example.invalid/start"),
        responses=[
            FakeResponse(status=302, headers={"location": "/final", "content-length": "2"}),
            FakeResponse(body=b"final"),
        ],
    )
    browser._route_request(route)
    assert route.fetch_urls == [
        "https://example.invalid/start",
        "https://example.invalid/final",
    ]
    assert route.fulfilled is not None
    assert len(browser._active_responses) == 2
    assert browser._active_responses[0].redirect_target is not None


@pytest.mark.parametrize(
    ("responses", "limits", "reason"),
    [
        ([FakeResponse(status=302, headers={})], {}, "redirect_target_unavailable"),
        (
            [FakeResponse(status=302, headers={"location": "https://other.invalid/"})],
            {},
            "out_of_scope",
        ),
        (
            [
                FakeResponse(status=302, headers={"location": "/one"}),
                FakeResponse(status=302, headers={"location": "/two"}),
            ],
            {"max_redirects": 1},
            "redirect_limit",
        ),
        (
            [FakeResponse(status=302, headers={"location": "/one"})],
            {"max_edges": 1},
            "request_limit",
        ),
    ],
)
def test_unit_redirect_003_invalid_redirects_fail_closed(
    tmp_path: Path,
    responses: list[FakeResponse],
    limits: dict[str, int],
    reason: str,
) -> None:
    browser = PlaywrightBrowser(_config(tmp_path, **limits))
    route = FakeRoute(FakeRequest("https://example.invalid/start"), responses=responses)
    browser._route_request(route)
    assert route.aborted is not None
    assert browser._blocked[-1][1] == reason


@pytest.mark.parametrize(
    ("response", "complete", "category"),
    [
        (FakeResponse(body=b"long", headers={"content-length": "4"}), False, "body_limit"),
        (FakeResponse(body=b"long", headers={}), False, "body_limit"),
        (FakeResponse(raises=True), False, "body_unavailable"),
        (FakeResponse(body=b"ok"), True, None),
    ],
)
def test_unit_response_001_body_acquisition_is_bounded(
    tmp_path: Path,
    response: FakeResponse,
    complete: bool,
    category: str | None,
) -> None:
    browser = PlaywrightBrowser(_config(tmp_path, max_body_bytes=2))
    observed = browser._capture_fetched_response(
        response,
        normalize_url("https://example.invalid/resource"),
        "image",
    )
    assert observed.body_complete is complete
    assert observed.failure_category == category


class FakePage:
    def __init__(
        self,
        *,
        values: object = (),
        rendered: object = None,
        fail: bool = False,
    ) -> None:
        self.values = values
        self.rendered = rendered or {"values": ["rendered"], "overflow": False}
        self.fail = fail
        self.url = "https://example.invalid/after"
        self.closed = False

    def eval_on_selector_all(self, selector: str, script: str, limit: int) -> object:
        return self.values

    def goto(self, *args: object, **kwargs: object) -> None:
        if self.fail:
            raise RuntimeError("synthetic navigation failure")

    def wait_for_timeout(self, timeout: int) -> None:
        pass

    def locator(self, selector: str) -> "FakePage":
        return self

    def evaluate(self, script: str, value: object) -> object:
        if isinstance(value, dict):
            return self.rendered
        self.url = value
        return None

    def click(self, **kwargs: object) -> None:
        if self.fail:
            raise RuntimeError("synthetic click failure")

    def close(self) -> None:
        self.closed = True


def test_unit_page_001_reference_and_action_inventories_are_bounded(tmp_path: Path) -> None:
    browser = PlaywrightBrowser(_config(tmp_path, max_edges=2, max_actions_per_page=1))
    assert browser._references(FakePage(values="invalid")) == ((), False)
    assert browser._references(FakePage(values=["/a", "/b", "/c"])) == (
        ("/a", "/b"),
        True,
    )
    assert browser._interaction_selectors(FakePage(values=["one", "two"])) == (("one",), True)
    assert browser._interaction_selectors(FakePage(values=3)) == ((), False)


def test_unit_page_002_rendered_surfaces_are_encoded_and_bounded(tmp_path: Path) -> None:
    browser = PlaywrightBrowser(_config(tmp_path, max_body_bytes=4, max_edges=2))
    surfaces, overflow = browser._page_rendered_surfaces(
        FakePage(rendered={"values": ["abc", "def"], "overflow": False})
    )
    assert surfaces == (b"abc", b"d")
    assert overflow

    surfaces, overflow = browser._page_rendered_surfaces(
        FakePage(rendered={"values": ["ok"], "overflow": False})
    )
    assert surfaces == (b"ok",)
    assert not overflow


def test_unit_action_001_replay_success_failure_and_closed_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    browser = PlaywrightBrowser(_config(tmp_path))
    start = normalize_url("https://example.invalid/")
    assert not browser._replay_interaction(start, "button").successful

    successful_page = FakePage()
    browser._context = SimpleNamespace(new_page=lambda: successful_page)
    monkeypatch.setattr(browser, "_references", lambda page: (("/next",), False))
    successful = browser._replay_interaction(start, "button")
    assert successful.successful and successful.final_url is not None
    assert successful.rendered_surfaces == (b"rendered",)
    assert successful_page.closed

    failed_page = FakePage(fail=True)
    browser._context = SimpleNamespace(new_page=lambda: failed_page)
    failed = browser._replay_interaction(start, "button")
    assert not failed.successful and failed.failure_category == "interaction_failed"


def test_unit_net_001_address_resolution_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _resolved_addresses_are_allowed("anything", allow_private=True)
    monkeypatch.setattr(
        browser_module.socket,
        "getaddrinfo",
        lambda host, port: [(None, None, None, None, ("8.8.8.8", 0))],
    )
    assert _resolved_addresses_are_allowed("example.invalid", allow_private=False)
    monkeypatch.setattr(
        browser_module.socket,
        "getaddrinfo",
        lambda host, port: [(None, None, None, None, ("127.0.0.1", 0))],
    )
    assert not _resolved_addresses_are_allowed("example.invalid", allow_private=False)

    def fail(host: str, port: object) -> object:
        raise OSError("synthetic resolution failure")

    monkeypatch.setattr(browser_module.socket, "getaddrinfo", fail)
    assert not _resolved_addresses_are_allowed("example.invalid", allow_private=False)


def test_unit_browser_002_deadline_websocket_and_successful_startup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    browser = PlaywrightBrowser(_config(tmp_path))
    assert browser._timeout_ms() == browser._config.limits.request_timeout_ms
    browser._deadline = browser_module.monotonic() - 1
    with pytest.raises(BrowserOperationError):
        browser._timeout_ms()

    socket_route = SimpleNamespace(url="wss://example.invalid/socket", close=lambda: None)
    browser._block_websocket(socket_route)
    assert browser._blocked[-1][1] == "unsupported_websocket"

    class Context:
        def set_default_timeout(self, timeout: int) -> None:
            pass

        def route(self, pattern: str, callback: object) -> None:
            pass

        def route_web_socket(self, pattern: str, callback: object) -> None:
            pass

        def on(self, event: str, callback: object) -> None:
            pass

        def close(self) -> None:
            pass

    class LaunchedBrowser:
        def new_context(self, **kwargs: object) -> Context:
            return Context()

        def close(self) -> None:
            pass

    class Chromium:
        def launch(self, *, headless: bool) -> LaunchedBrowser:
            return LaunchedBrowser()

    class Runner:
        chromium = Chromium()

        def close(self) -> None:
            pass

    monkeypatch.setattr(
        browser_module,
        "sync_playwright",
        lambda: SimpleNamespace(start=lambda: Runner()),
    )
    started = PlaywrightBrowser(_config(tmp_path)).__enter__()
    assert started._context is not None
    started.__exit__(None, None, None)


def test_unit_browser_003_explore_success_without_real_browser(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    browser = PlaywrightBrowser(_config(tmp_path))
    page = FakePage()
    browser._context = SimpleNamespace(new_page=lambda: page)
    monkeypatch.setattr(browser, "_page_references", lambda supplied: (("/next",), False))
    monkeypatch.setattr(browser, "_interaction_selectors", lambda supplied: ((), False))
    observation = browser.explore(normalize_url("https://example.invalid/"))
    assert observation.references == ("/next",)
    assert observation.issues == ()
    assert page.closed


def test_unit_browser_001_startup_exploration_and_cleanup_failures_are_sanitized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    browser = PlaywrightBrowser(_config(tmp_path))
    with pytest.raises(BrowserOperationError):
        browser.explore(normalize_url("https://example.invalid/"))

    page = FakePage(fail=True)
    browser._context = SimpleNamespace(new_page=lambda: page)
    with pytest.raises(BrowserOperationError):
        browser.explore(normalize_url("https://example.invalid/"))
    assert page.closed

    class Runner:
        @property
        def chromium(self) -> object:
            raise RuntimeError("synthetic startup failure")

        def close(self) -> None:
            pass

    monkeypatch.setattr(
        browser_module,
        "sync_playwright",
        lambda: SimpleNamespace(start=lambda: Runner()),
    )
    with pytest.raises(BrowserOperationError):
        PlaywrightBrowser(_config(tmp_path)).__enter__()

    class BadClose:
        def close(self) -> None:
            raise RuntimeError("synthetic cleanup failure")

    browser._context = BadClose()
    with pytest.raises(BrowserOperationError):
        browser.__exit__(None, None, None)
