from pathlib import Path

from visualping_crawler.crawl import run_crawl
from visualping_crawler.models import (
    BasicAuthCredentials,
    BrowserObservation,
    BrowserSessionFailure,
    CrawlerConfig,
    CrawlLimits,
    InteractionObservation,
    ObservedResponse,
)
from visualping_crawler.policy import normalize_url


def _synthetic_match(index: int) -> bytes:
    return b"VISUAL" + b"PING{" + f"{index:016x}".encode() + b"}"


class FakeBrowser:
    def explore(self, url: object) -> BrowserObservation:
        body = b"".join(_synthetic_match(index) for index in range(8))
        return BrowserObservation(
            requested_url=url,
            responses=(ObservedResponse(url, 200, "document", (), body, True),),
            references=(),
            blocked=(),
        )


class RenderedBrowser:
    def explore(self, url: object) -> BrowserObservation:
        return BrowserObservation(
            requested_url=url,
            responses=(ObservedResponse(url, 200, "document", (), b"no match", True),),
            references=(),
            blocked=(),
            rendered_surfaces=tuple(_synthetic_match(index) for index in range(8)),
        )


class InteractionRenderedBrowser:
    def explore(self, url: object) -> BrowserObservation:
        return BrowserObservation(
            requested_url=url,
            responses=(ObservedResponse(url, 200, "document", (), b"no match", True),),
            references=(),
            blocked=(),
            rendered_surfaces=tuple(_synthetic_match(index) for index in range(4)),
            interactions=(
                InteractionObservation(
                    "button",
                    (),
                    rendered_surfaces=tuple(_synthetic_match(index) for index in range(4, 8)),
                ),
            ),
        )


class RecordingBrowser:
    def __init__(self) -> None:
        self.urls: list[str] = []

    def explore(self, url: object) -> BrowserObservation:
        self.urls.append(url.text)
        return BrowserObservation(
            requested_url=url,
            responses=(ObservedResponse(url, 200, "document", (), b"ok", True),),
            references=(),
            blocked=(),
        )


class FlakyBrowser(FakeBrowser):
    def __init__(self, failures: int) -> None:
        self.failures = failures

    def explore(self, url: object) -> BrowserObservation:
        if self.failures:
            self.failures -= 1
            raise BrowserSessionFailure("sanitized")
        return super().explore(url)


def test_unit_crawl_001_exact_eight_drains_work(tmp_path: Path) -> None:
    start = normalize_url("https://example.invalid/")
    config = CrawlerConfig(
        start,
        BasicAuthCredentials("user", "password"),
        tmp_path / ".crawler-results/results.txt",
        CrawlLimits(),
    )
    result = run_crawl(config, FakeBrowser())
    assert result.token_count == 8
    assert result.pending_count == 0
    assert result.gap_count == 0
    assert result.all_work_terminal
    assert result.all_responses_inspected


def test_unit_crawl_002_target_terminalizes_queued_discovery(tmp_path: Path) -> None:
    start = normalize_url("https://example.invalid/")

    class Browser:
        def __init__(self) -> None:
            self.urls: list[str] = []

        def explore(self, url: object) -> BrowserObservation:
            self.urls.append(url.text)
            body = b"".join(_synthetic_match(index) for index in range(8))
            return BrowserObservation(
                requested_url=url,
                responses=(ObservedResponse(url, 200, "document", (), body, True),),
                references=("/not-required",),
                blocked=(),
            )

    browser = Browser()
    config = CrawlerConfig(
        start,
        BasicAuthCredentials("user", "password"),
        tmp_path / ".crawler-results/results.txt",
        CrawlLimits(),
    )
    result = run_crawl(config, browser)
    assert browser.urls == ["https://example.invalid/"]
    assert result.pending_count == 0
    assert result.gap_count == 0
    assert any(item["outcome"] == "not_required_after_target" for item in result.artifact["work"])


def test_unit_scan_004_rendered_surfaces_are_scanned_without_persistence(tmp_path: Path) -> None:
    start = normalize_url("https://example.invalid/")
    config = CrawlerConfig(
        start,
        BasicAuthCredentials("user", "password"),
        tmp_path / ".crawler-results/results.txt",
        CrawlLimits(),
    )
    result = run_crawl(config, RenderedBrowser())
    assert result.token_count == 8
    assert "rendered_surfaces" not in result.artifact
    assert all("rendered_surfaces" not in item for item in result.artifact["responses"])


def test_unit_scan_005_post_interaction_surfaces_are_scanned(tmp_path: Path) -> None:
    start = normalize_url("https://example.invalid/")
    config = CrawlerConfig(
        start,
        BasicAuthCredentials("user", "password"),
        tmp_path / ".crawler-results/results.txt",
        CrawlLimits(),
    )
    result = run_crawl(config, InteractionRenderedBrowser())
    assert result.token_count == 8


def test_unit_scan_006_incomplete_extraction_opens_gap(tmp_path: Path) -> None:
    from visualping_crawler.extractor import ResponseExtractor

    start = normalize_url("https://example.invalid/")

    class ImageBrowser:
        def explore(self, url: object) -> BrowserObservation:
            return BrowserObservation(
                requested_url=url,
                responses=(
                    ObservedResponse(
                        url,
                        200,
                        "image",
                        (),
                        b"not-an-image",
                        True,
                        content_type="image/png",
                    ),
                ),
                references=(),
                blocked=(),
            )

    config = CrawlerConfig(
        start,
        BasicAuthCredentials("user", "password"),
        tmp_path / ".crawler-results/results.txt",
        CrawlLimits(),
    )
    result = run_crawl(config, ImageBrowser(), ResponseExtractor(enable_ocr=False))
    assert result.gap_count == 1
    assert result.artifact["gaps"][0]["reason"] == "extraction_incomplete"
    assert not result.all_responses_inspected


def test_unit_disc_003_only_the_configured_start_url_is_seeded(tmp_path: Path) -> None:
    start = normalize_url("https://example.invalid/start")
    config = CrawlerConfig(
        start,
        BasicAuthCredentials("user", "password"),
        tmp_path / ".crawler-results/results.txt",
        CrawlLimits(),
    )
    browser = RecordingBrowser()
    result = run_crawl(config, browser)
    assert browser.urls == ["https://example.invalid/start"]
    assert [item["method"] for item in result.artifact["edges"] if item["source_id"] == "root"] == [
        "start"
    ]


def test_unit_comp_001_each_completion_term_is_required(tmp_path: Path) -> None:
    start = normalize_url("https://example.invalid/")
    config = CrawlerConfig(
        start,
        BasicAuthCredentials("user", "password"),
        tmp_path / ".crawler-results/results.txt",
        CrawlLimits(),
    )
    result = run_crawl(config, FakeBrowser())
    assert result.completion_facts(cleanup_complete=True, artifact_durable=True).successful
    assert not result.completion_facts(cleanup_complete=False, artifact_durable=True).successful
    assert not result.completion_facts(cleanup_complete=True, artifact_durable=False).successful


def test_unit_retry_001_transient_failure_is_retried(tmp_path: Path) -> None:
    start = normalize_url("https://example.invalid/")
    config = CrawlerConfig(
        start,
        BasicAuthCredentials("user", "password"),
        tmp_path / ".crawler-results/results.txt",
        CrawlLimits(max_retries=1),
    )
    result = run_crawl(config, FlakyBrowser(1))
    assert result.token_count == 8
    outcomes = [item["outcome"] for item in result.artifact["attempts"]]
    assert outcomes[:2] == [
        "transient_failure",
        "observed",
    ]
    assert all(outcome == "observed" for outcome in outcomes[2:])


def test_unit_retry_002_exhaustion_is_a_terminal_gap(tmp_path: Path) -> None:
    start = normalize_url("https://example.invalid/")
    config = CrawlerConfig(
        start,
        BasicAuthCredentials("user", "password"),
        tmp_path / ".crawler-results/results.txt",
        CrawlLimits(max_retries=1),
    )
    result = run_crawl(config, FlakyBrowser(2))
    assert result.token_count == 0
    assert result.gap_count == 1
    assert result.pending_count == 0
    assert result.artifact["gaps"][0]["reason"] == "retry_exhausted"
