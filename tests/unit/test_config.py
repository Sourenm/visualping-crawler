from pathlib import Path

import pytest

from visualping_crawler.config import parse_runtime_config
from visualping_crawler.models import ConfigurationError, CrawlLimits


def _environment() -> dict[str, str]:
    return {
        "VISUALPING_START_URL": "https://example.invalid/",
        "VISUALPING_BASIC_USERNAME": "synthetic-user",
        "VISUALPING_BASIC_PASSWORD": "synthetic-password",
    }


def test_unit_cfg_001_environment_config_is_redacted(tmp_path: Path) -> None:
    config = parse_runtime_config([], _environment(), project_root=tmp_path)
    assert config.limits == CrawlLimits()
    assert config.output_path == tmp_path / ".crawler-results/results.txt"
    assert repr(config) == "CrawlerConfig(<redacted>)"
    assert "synthetic" not in repr(config.credentials)


def test_unit_cfg_002_sensitive_cli_arguments_are_not_supported(tmp_path: Path) -> None:
    environment = _environment()
    with pytest.raises(SystemExit):
        parse_runtime_config(["--username", "replacement"], environment, project_root=tmp_path)


@pytest.mark.parametrize("name", ["VISUALPING_BASIC_USERNAME", "VISUALPING_BASIC_PASSWORD"])
def test_unit_cfg_003_environment_credentials_are_complete(name: str, tmp_path: Path) -> None:
    environment = _environment()
    del environment[name]
    with pytest.raises(ConfigurationError):
        parse_runtime_config([], environment, project_root=tmp_path)


def test_unit_cfg_004_output_environment_override_is_ignored(tmp_path: Path) -> None:
    environment = _environment() | {"CRAWLER_OUTPUT_PATH": "../outside.json"}
    config = parse_runtime_config([], environment, project_root=tmp_path)
    assert config.output_path == tmp_path / ".crawler-results/results.txt"


def test_unit_cfg_004c_output_root_must_not_be_a_symlink(tmp_path: Path) -> None:
    target = tmp_path / "actual-results"
    target.mkdir()
    (tmp_path / ".crawler-results").symlink_to(target, target_is_directory=True)
    with pytest.raises(ConfigurationError):
        parse_runtime_config([], _environment(), project_root=tmp_path)


def test_unit_cfg_005_http_and_private_addresses_need_opt_in(tmp_path: Path) -> None:
    environment = _environment() | {"VISUALPING_START_URL": "http://127.0.0.1/"}
    with pytest.raises(ConfigurationError):
        parse_runtime_config([], environment, project_root=tmp_path)
    environment |= {"CRAWLER_ALLOW_HTTP": "true", "CRAWLER_ALLOW_PRIVATE_ADDRESSES": "true"}
    config = parse_runtime_config([], environment, project_root=tmp_path)
    assert config.allow_http and config.allow_private_addresses


@pytest.mark.parametrize(
    "environment",
    [
        _environment() | {"VISUALPING_START_URL": "not-a-url"},
        _environment() | {"CRAWLER_MAX_URLS": "not-an-integer"},
    ],
)
def test_unit_cfg_006_boundary_errors_are_sanitized(
    environment: dict[str, str], tmp_path: Path
) -> None:
    with pytest.raises(ConfigurationError) as captured:
        parse_runtime_config([], environment, project_root=tmp_path)
    assert "not-a" not in str(captured.value)
