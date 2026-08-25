import os
import sys
from collections.abc import Mapping, Sequence

from visualping_crawler.browser import BrowserOperationError, PlaywrightBrowser
from visualping_crawler.config import parse_runtime_config
from visualping_crawler.crawl import run_crawl
from visualping_crawler.models import ConfigurationError, CrawlResult
from visualping_crawler.store import PersistenceError, write_results


def render_safe_summary(result: CrawlResult, *, successful: bool) -> str:
    status = "success" if successful else "incomplete"
    persistence = "written" if successful else "not_written"
    return (
        f"status={status} matches={result.token_count} "
        f"pending={result.pending_count} gaps={result.gap_count} results={persistence}"
    )


def main(argv: Sequence[str], environ: Mapping[str, str]) -> int:
    try:
        config = parse_runtime_config(argv, environ)
    except (ConfigurationError, SystemExit):
        print("status=configuration_error", file=sys.stderr)
        return 2
    try:
        with PlaywrightBrowser(config) as browser:
            result = run_crawl(config, browser)
        if result.token_count != 8:
            print(render_safe_summary(result, successful=False))
            return 3
        write_results(config.output_path, result.artifact["tokens"])
        facts = result.completion_facts(cleanup_complete=True, artifact_durable=True)
        print(render_safe_summary(result, successful=facts.successful))
        return 0 if facts.successful else 3
    except PersistenceError:
        print("status=persistence_error", file=sys.stderr)
        return 4
    except BrowserOperationError:
        print("status=browser_error", file=sys.stderr)
        return 4
    except Exception:
        print("status=internal_error", file=sys.stderr)
        return 4


def entrypoint() -> None:
    raise SystemExit(main(sys.argv[1:], os.environ))
