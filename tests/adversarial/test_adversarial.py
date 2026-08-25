import json
import random
from pathlib import Path

import pytest

from visualping_crawler.config import parse_runtime_config
from visualping_crawler.crawl import run_crawl
from visualping_crawler.models import (
    BasicAuthCredentials,
    BrowserObservation,
    ConfigurationError,
    CrawlerConfig,
    CrawlLimits,
    ObservedResponse,
    ScopeDecision,
    UrlValidationError,
)
from visualping_crawler.policy import classify_scope, normalize_url
from visualping_crawler.scanner import IncrementalTokenScanner, scan_surfaces
from visualping_crawler.store import PersistenceError, write_results

pytestmark = pytest.mark.adversarial


def _environment() -> dict[str, str]:
    return {
        "VISUALPING_START_URL": "https://example.invalid/",
        "VISUALPING_BASIC_USERNAME": "generated-user-canary",
        "VISUALPING_BASIC_PASSWORD": "generated-password-canary",
    }


def _results() -> list[str]:
    return [f"VISUALPING{{{index:016x}}}" for index in range(8)]


@pytest.mark.parametrize(
    "raw",
    [
        "https://example.invalid/\x00hidden",
        "https://example.invalid:99999/",
        "https:///missing-host",
        "javascript:location.href='/hidden'",
        "//user@example.invalid/path",
    ],
)
def test_adv_url_001_malformed_and_smuggled_urls_fail_closed(raw: str) -> None:
    with pytest.raises(UrlValidationError):
        normalize_url(raw)


def test_adv_auth_001_origin_and_method_must_both_match() -> None:
    start = normalize_url("https://example.invalid/")
    variants = [
        ("http://example.invalid/", "GET", ScopeDecision.OUT_OF_SCOPE),
        ("https://example.invalid:444/", "GET", ScopeDecision.OUT_OF_SCOPE),
        ("https://example.invalid/", "post", ScopeDecision.UNSAFE_METHOD),
        ("https://other.invalid/", "HEAD", ScopeDecision.OUT_OF_SCOPE),
    ]
    for raw, method, expected in variants:
        assert (
            classify_scope(
                normalize_url(raw),
                start.origin,
                method,
                allow_private_addresses=False,
            )
            == expected
        )


def test_adv_cfg_001_invalid_bounds_and_booleans_are_sanitized(tmp_path: Path) -> None:
    with pytest.raises((ConfigurationError, ValueError)) as captured:
        parse_runtime_config(
            [],
            _environment() | {"CRAWLER_MAX_URLS": "0", "CRAWLER_ALLOW_HTTP": "sometimes"},
            project_root=tmp_path,
        )
    message = str(captured.value)
    assert "generated-user-canary" not in message
    assert "generated-password-canary" not in message


@pytest.mark.parametrize("argument", ["0", "100001"])
def test_adv_cfg_002_cli_bounds_fail_closed(tmp_path: Path, argument: str) -> None:
    with pytest.raises(ConfigurationError):
        parse_runtime_config(["--max-urls", argument], _environment(), project_root=tmp_path)


def test_adv_leak_001_sensitive_models_are_redacted() -> None:
    credentials = BasicAuthCredentials("generated-user-canary", "generated-password-canary")
    assert repr(credentials) == "BasicAuthCredentials(<redacted>)"
    assert "canary" not in str(credentials)


def test_adv_tok_001_seeded_chunking_and_near_matches() -> None:
    rng = random.Random(731_993)
    value = b"VISUAL" + b"PING{" + b"aB09" * 4 + b"}"
    payload = b"x" * 513 + value + b"y" * 513
    for _ in range(100):
        scanner = IncrementalTokenScanner()
        cursor = 0
        while cursor < len(payload):
            width = rng.randint(1, 31)
            scanner.feed(payload[cursor : cursor + width])
            cursor += width
        assert scanner.finish() == frozenset({value})
    assert scan_surfaces([value + b"0", b"x" + value]) == frozenset({value})


def test_adv_bnd_002_oversized_rendered_surface_opens_gap_without_persistence(
    tmp_path: Path,
) -> None:
    start = normalize_url("https://example.invalid/")
    sensitive_surface = b"VISUALPING{" + b"a" * 16 + b"}"

    class Browser:
        def explore(self, url: object) -> BrowserObservation:
            return BrowserObservation(
                requested_url=url,
                responses=(ObservedResponse(url, 200, "document", (), b"x", True),),
                references=(),
                blocked=(),
                rendered_surfaces=(sensitive_surface,),
            )

    config = CrawlerConfig(
        start,
        BasicAuthCredentials("user", "password"),
        tmp_path / ".crawler-results/results.txt",
        CrawlLimits(max_total_bytes=2),
    )
    result = run_crawl(config, Browser())
    assert "total_surface_limit" in {item["reason"] for item in result.artifact["gaps"]}
    assert sensitive_surface.decode() not in json.dumps(result.artifact)


def test_adv_store_001_symlink_directory_is_rejected(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    directory = tmp_path / "results"
    directory.symlink_to(target, target_is_directory=True)
    with pytest.raises(PersistenceError):
        write_results(directory / "results.txt", _results())
    assert list(target.iterdir()) == []


def test_adv_store_002_validation_failure_leaves_no_temp(tmp_path: Path) -> None:
    destination = tmp_path / "results/results.txt"
    with pytest.raises(PersistenceError):
        write_results(destination, [*_results()[:7], object()])
    assert not destination.exists()
    assert not destination.parent.exists()
