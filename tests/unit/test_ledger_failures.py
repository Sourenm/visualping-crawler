from pathlib import Path

from visualping_crawler.crawl import run_crawl
from visualping_crawler.models import (
    BasicAuthCredentials,
    BrowserObservation,
    CrawlerConfig,
    CrawlLimits,
    InteractionObservation,
    ObservedResponse,
)
from visualping_crawler.policy import normalize_url


def _config(tmp_path: Path, **limits: int) -> CrawlerConfig:
    start = normalize_url("https://example.invalid/")
    return CrawlerConfig(
        start,
        BasicAuthCredentials("user", "password"),
        tmp_path / ".crawler-results/results.txt",
        CrawlLimits(**limits),
    )


class ObservationBrowser:
    def __init__(self, observation: BrowserObservation) -> None:
        self.observation = observation

    def explore(self, url: object) -> BrowserObservation:
        return self.observation


def test_unit_gap_001_incomplete_response_and_failed_action_are_gaps(tmp_path: Path) -> None:
    url = normalize_url("https://example.invalid/")
    observation = BrowserObservation(
        requested_url=url,
        responses=(ObservedResponse(url, 200, "document", (), None, False, "body_limit"),),
        references=(),
        blocked=(("https://example.invalid/post", "unsafe_method"),),
        interactions=(
            InteractionObservation(
                "html > button:nth-of-type(1)",
                (),
                successful=False,
                failure_category="interaction_failed",
            ),
        ),
        issues=("action_limit",),
    )
    result = run_crawl(_config(tmp_path), ObservationBrowser(observation))
    reasons = {item["reason"] for item in result.artifact["gaps"]}
    assert reasons == {"body_limit", "unsafe_method", "interaction_failed", "action_limit"}
    assert result.pending_count == 0


def test_unit_limit_001_url_and_total_body_limits_open_gaps(tmp_path: Path) -> None:
    url = normalize_url("https://example.invalid/")
    observation = BrowserObservation(
        requested_url=url,
        responses=(ObservedResponse(url, 200, "document", (), b"ab", True),),
        references=("/one", "/two"),
        blocked=(),
    )
    result = run_crawl(
        _config(tmp_path, max_urls=1, max_total_bytes=1),
        ObservationBrowser(observation),
    )
    reasons = {item["reason"] for item in result.artifact["gaps"]}
    assert reasons == {"url_limit", "total_body_limit"}


def test_unit_run_001_ninth_unique_match_is_an_invariant_gap(tmp_path: Path) -> None:
    url = normalize_url("https://example.invalid/")
    values = b"".join(b"VISUAL" + b"PING{" + f"{index:016x}".encode() + b"}" for index in range(9))
    observation = BrowserObservation(
        requested_url=url,
        responses=(ObservedResponse(url, 200, "document", (), values, True),),
        references=(),
        blocked=(),
    )
    result = run_crawl(_config(tmp_path), ObservationBrowser(observation))
    assert result.token_count == 9
    assert result.artifact["gaps"][0]["reason"] == "result_count_mismatch"
