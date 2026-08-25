from pathlib import Path
from types import SimpleNamespace

import pytest

from visualping_crawler import cli
from visualping_crawler.browser import BrowserOperationError
from visualping_crawler.models import CrawlResult
from visualping_crawler.store import PersistenceError


def _result(token_count: int = 8) -> CrawlResult:
    return CrawlResult(
        artifact={"tokens": [f"VISUALPING{{{index:016x}}}" for index in range(token_count)]},
        token_count=token_count,
        pending_count=0,
        gap_count=0,
        all_work_terminal=True,
        all_responses_inspected=True,
    )


def test_unit_summary_001_contains_only_safe_counts() -> None:
    summary = cli.render_safe_summary(_result(), successful=True)
    assert summary == "status=success matches=8 pending=0 gaps=0 results=written"


def test_unit_main_001_configuration_error_is_sanitized(capsys: pytest.CaptureFixture[str]) -> None:
    secret = "runtime-secret-canary"
    assert cli.main([], {"VISUALPING_BASIC_PASSWORD": secret}) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "status=configuration_error\n"
    assert secret not in captured.err


def test_unit_main_002_success_writes_then_reports(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    config = SimpleNamespace(output_path=tmp_path / "results.txt")
    result = _result()
    calls: list[tuple[str, object]] = []

    class Browser:
        def __init__(self, supplied: object) -> None:
            calls.append(("browser", supplied))

        def __enter__(self) -> "Browser":
            return self

        def __exit__(self, *args: object) -> None:
            calls.append(("closed", self))

    monkeypatch.setattr(cli, "parse_runtime_config", lambda argv, environ: config)
    monkeypatch.setattr(cli, "PlaywrightBrowser", Browser)
    monkeypatch.setattr(cli, "run_crawl", lambda supplied, browser: result)
    monkeypatch.setattr(
        cli,
        "write_results",
        lambda path, tokens: calls.append(("written", tokens)),
    )
    assert cli.main([], {}) == 0
    assert capsys.readouterr().out.startswith("status=success matches=8")
    assert [name for name, _ in calls] == ["browser", "closed", "written"]


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (PersistenceError("sanitized"), "status=persistence_error\n"),
        (BrowserOperationError("sanitized"), "status=browser_error\n"),
        (RuntimeError("synthetic"), "status=internal_error\n"),
    ],
)
def test_unit_main_003_runtime_failures_are_sanitized(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    error: Exception,
    expected: str,
) -> None:
    config = SimpleNamespace(output_path=Path(".crawler-results/results.txt"))

    class Browser:
        def __init__(self, supplied: object) -> None:
            pass

        def __enter__(self) -> "Browser":
            if isinstance(error, BrowserOperationError):
                raise error
            return self

        def __exit__(self, *args: object) -> None:
            pass

    monkeypatch.setattr(cli, "parse_runtime_config", lambda argv, environ: config)
    monkeypatch.setattr(cli, "PlaywrightBrowser", Browser)
    monkeypatch.setattr(cli, "run_crawl", lambda supplied, browser: _result())

    def fail(path: Path, tokens: object) -> None:
        raise error

    monkeypatch.setattr(cli, "write_results", fail)
    assert cli.main([], {}) == 4
    assert capsys.readouterr().err == expected
