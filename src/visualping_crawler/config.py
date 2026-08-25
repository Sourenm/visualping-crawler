import argparse
import os
from collections.abc import Mapping, Sequence
from pathlib import Path

from visualping_crawler.models import (
    BasicAuthCredentials,
    ConfigurationError,
    CrawlerConfig,
    CrawlLimits,
    UrlValidationError,
)
from visualping_crawler.policy import is_special_address, normalize_url


def _environment_boolean(environ: Mapping[str, str], name: str) -> bool:
    value = environ.get(name, "").strip().lower()
    if value in {"", "0", "false", "no"}:
        return False
    if value in {"1", "true", "yes"}:
        return True
    raise ConfigurationError(f"{name} must be a boolean")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="visualping-crawler")
    parser.add_argument("--allow-http", action="store_true")
    parser.add_argument("--allow-private-addresses", action="store_true")
    parser.add_argument("--max-urls", type=int)
    parser.add_argument("--max-edges", type=int)
    parser.add_argument("--max-actions-per-page", type=int)
    parser.add_argument("--max-depth", type=int)
    parser.add_argument("--max-redirects", type=int)
    parser.add_argument("--max-retries", type=int)
    parser.add_argument("--max-body-bytes", type=int)
    parser.add_argument("--max-total-bytes", type=int)
    parser.add_argument("--request-timeout-ms", type=int)
    parser.add_argument("--settle-timeout-ms", type=int)
    parser.add_argument("--wall-time-seconds", type=int)
    return parser


def _credential_pair(environ: Mapping[str, str]) -> BasicAuthCredentials:
    username = environ.get("VISUALPING_BASIC_USERNAME", "")
    password = environ.get("VISUALPING_BASIC_PASSWORD", "")
    if not username or not password:
        raise ConfigurationError("environment credentials must be a complete non-empty pair")
    return BasicAuthCredentials(username, password)


def _safe_output_path(project_root: Path) -> Path:
    results_root = Path(os.path.abspath(project_root / ".crawler-results"))
    candidate = Path(os.path.abspath(results_root / "results.txt"))
    if candidate.parent != results_root:
        raise ConfigurationError("output must be a direct file beneath .crawler-results")
    if results_root.is_symlink() or candidate.is_symlink():
        raise ConfigurationError("output path must not contain symlinks")
    return candidate


def parse_runtime_config(
    argv: Sequence[str],
    environ: Mapping[str, str],
    *,
    project_root: Path | None = None,
) -> CrawlerConfig:
    namespace = _parser().parse_args(list(argv))
    root = (project_root or Path.cwd()).resolve()
    start_raw = environ.get("VISUALPING_START_URL", "")
    if not start_raw:
        raise ConfigurationError("start URL is required")
    try:
        start_url = normalize_url(start_raw)
    except UrlValidationError as error:
        raise ConfigurationError("start URL is invalid") from error
    allow_http = namespace.allow_http or _environment_boolean(environ, "CRAWLER_ALLOW_HTTP")
    allow_private = namespace.allow_private_addresses or _environment_boolean(
        environ, "CRAWLER_ALLOW_PRIVATE_ADDRESSES"
    )
    if start_url.origin.scheme == "http" and not allow_http:
        raise ConfigurationError("HTTP requires explicit opt-in")
    if is_special_address(start_url.origin.host) and not allow_private:
        raise ConfigurationError("special addresses require explicit opt-in")
    defaults = CrawlLimits()
    try:
        values: dict[str, int] = {}
        for name, default in vars(defaults).items():
            cli_value = getattr(namespace, name)
            values[name] = (
                cli_value
                if cli_value is not None
                else int(environ.get(f"CRAWLER_{name.upper()}", default))
            )
        limits = CrawlLimits(**values)
    except (TypeError, ValueError) as error:
        raise ConfigurationError("crawl limits must be positive integers") from error
    return CrawlerConfig(
        start_url=start_url,
        credentials=_credential_pair(environ),
        output_path=_safe_output_path(root),
        limits=limits,
        allow_http=allow_http,
        allow_private_addresses=allow_private,
    )
