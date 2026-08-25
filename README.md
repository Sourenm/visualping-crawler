# Bounded Authorized Browser Crawler

This is a small, synchronous Python crawler for an explicitly authorized website. It uses a
fresh headless Chromium context to discover same-origin pages, browser-loaded resources,
URL-bearing DOM attributes, redirects, and a finite set of visible navigation controls. It
examines complete response bodies, response-header values, normalized response URLs, and
discovered URL attributes for the configured match shape. It also inspects bounded rendered DOM,
open shadow-root and browser storage values, structured JavaScript strings, image metadata, and
enhanced OCR surfaces in memory. Sensitive matches are never printed.

Use it only against an origin you are authorized to access. The operator is responsible for
that authorization and for securely retaining or disposing of the local result artifact.

## Install

Python 3.13 or newer is required. From the repository root:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/python -m playwright install chromium
```

Tesseract must also be installed and available on `PATH` for image-text extraction. For example,
use `brew install tesseract` on macOS or the distribution package on Linux.

Runtime dependency versions and the Chromium revision are pinned by `pyproject.toml` and
`requirements.lock`. Runtime execution never installs software.

## Configure and run

The target and Basic Auth credentials are environment-only inputs so they do not appear in
process arguments:

```sh
export VISUALPING_START_URL='https://authorized.example/'
export VISUALPING_BASIC_USERNAME='operator-supplied-user'
export VISUALPING_BASIC_PASSWORD='operator-supplied-password'
.venv/bin/python -m visualping_crawler
```

The only persisted runtime output is `.crawler-results/results.txt`, with one password per line.
The destination must not already exist; this no-clobber rule prevents accidental loss of an
earlier result. The target URL, credentials, response bodies, cookies, authorization headers,
and crawl graph are never written to ordinary output, documentation, test fixtures, or workflow
reports.

Plain HTTP and literal private/special addresses require explicit operator opt-ins:

```sh
.venv/bin/python -m visualping_crawler --allow-http --allow-private-addresses
```

The flags do not expand origin scope. Basic Auth is removed from page-supplied headers and
added only after each request or redirect hop passes exact scheme/host/effective-port,
GET/HEAD, and address checks. A denied request is aborted before dispatch.

## Discovery and safety bounds

The crawler starts at the configured homepage and serially drains a normalized-URL frontier.
Chromium loads documents, frames, scripts, styles, images, fonts, media, and fetch/XHR traffic.
The crawler also inventories `href`, `src`, `srcset`, `poster`, and `data` values, explicitly
navigates accepted references not otherwise loaded, and replays visible enabled buttons,
link/button roles, click handlers, and anchors without `href` from fresh page state.

It does not guess paths, use wordlists, or inspect robots/sitemap inventory. After each HTML load
and replayed interaction, rendered DOM, open shadow roots, and local/session storage keys and
values are scanned transiently. Complete script and image responses receive bounded in-memory
analysis for encoded metadata, structured string fragments, and OCR variants. Those surfaces are
discarded immediately and are never persisted.

Forms, inputs, uploads, downloads, non-GET/HEAD requests, cross-origin navigation, and controls
whose labels indicate destructive or state-changing behavior are excluded. A required action
that cannot be reproduced becomes a completeness gap, never an implicit success. GET itself
can have server-side effects; authorization remains an operator responsibility.

Defaults can be lowered or raised with the corresponding `--<name>` option or uppercase
`CRAWLER_<NAME>` environment variable:

| Bound | Default |
|---|---:|
| normalized URLs | 1,024 |
| discovery/request edges | 32,768 |
| actions per page | 64 |
| discovery depth | 16 |
| redirects per request | 10 |
| retries after an initial exploration failure | 2 |
| decoded bytes per body | 8 MiB |
| decoded bytes per run | 256 MiB |
| request timeout | 15 seconds |
| post-load settle | 250 milliseconds |
| wall time | 600 seconds |

Every bound is positive and fail-closed. Reaching one records an unresolved gap. The request
budget also bounds interception observations, while reference and action inventories are
truncated only after recording a gap.

## Completeness and exits

The assessment declares the expected cardinality: eight unique values. Once eight exact matches
have been extracted from complete authenticated responses or their browser-visible resource
representations, remaining queued navigation is marked unnecessary and the run stops. Exit `0`
requires exactly eight unique values, no earlier unresolved gap, complete inspection of every
observed response, clean browser shutdown, and a durable protected results file. Nine values,
fewer than eight after exhaustion, a limit, timeout, failed action, unavailable body, or exhausted
retry produces an orderly incomplete result and does not create `results.txt`.

| Exit | Meaning |
|---:|---|
| `0` | complete, exact result set, protected artifact written |
| `2` | invalid configuration or preflight |
| `3` | orderly incomplete/count mismatch/gap |
| `4` | browser, invariant, persistence, or internal failure |

Ordinary output contains only status and counts. `results.txt` contains only the eight passwords;
it contains no URL graph, response metadata, diagnostics, or credentials. Its directory is mode
`0700` and the file is mode `0600`. Both are ignored by Git. Dispose of it using an approved local
secure-deletion or encrypted-retention process; the crawler never overwrites or removes it.

## Architecture

- `config.py` decodes and validates the environment, nonsensitive flags, paths, and bounds.
- `policy.py` owns URL normalization and exact-origin/method/address decisions.
- `browser.py` owns Chromium, request interception, per-hop authentication, body acquisition,
  bounded rendered-surface capture, DOM inventory, and interaction replay.
- `extractor.py` performs bounded structured-script, image-metadata, and enhanced-OCR analysis.
- `scanner.py` performs exact byte matching and declared resource-reference extraction.
- `crawl.py` owns the sole mutable ledger and completion proof.
- `store.py` validates exactly eight unique passwords and performs an owner-only, fsynced,
  no-clobber `results.txt` commit.
- `cli.py` composes the run and emits sanitized status.

The implementation is intentionally serial, single-origin, output-only, and non-resumable.
It has no database, service, browser pool, alternate HTTP client, or distributed queue.

## Validate locally

Tests use generated synthetic values, loopback HTTP servers, and synthetic credentials. They
do not contact any challenge or production site:

```sh
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/python -m pytest tests/unit
.venv/bin/python -m pytest tests/integration
.venv/bin/python -m pytest tests/adversarial
.venv/bin/python -m pytest --cov=visualping_crawler --cov-branch
.venv/bin/python -m build
```

The integration server verifies that every same-origin request—including redirect hops—has
the expected Basic Auth value, a second origin receives zero traffic, and Chromium exposes
complete HTML, binary, gzip-decoded, and lengthless chunked bodies. Unit coverage also verifies
structured JavaScript reconstruction, encoded image metadata, enhanced OCR wiring, and the
passwords-only persistence contract.

## Assessment approach report

The following is a concise report suitable for the assessment submission, without target or
result values:

> I used a bounded Playwright/Chromium crawler starting only from the supplied homepage. Every
> same-origin request and redirect hop is intercepted, scope-checked, and sent with preemptive
> HTTP Basic Auth. Discovery comes from actual browser-loaded requests, frames, redirects,
> standard URL-bearing DOM attributes, and safely replayed visible navigation controls; it does
> not guess paths, use a wordlist, or inspect robots.txt. I normalize and deduplicate URLs while
> retaining an in-memory ledger of discovered edges, outcomes, failures, and pending work.
>
> For extraction, I inspect complete response bodies, response-header values, final URLs,
> rendered DOM/shadow/storage surfaces, scripts, styles, and images. In addition to literal
> matches, bounded resource analysis reconstructs split JavaScript strings, decodes image
> metadata, and applies contrast/threshold/scale/sharpen OCR variants. Raw bodies, credentials,
> URLs, and diagnostics are discarded rather than persisted.
>
> Completeness is tied to the challenge's declared cardinality of eight: results are exact-format
> validated and deduplicated, and the crawler succeeds only after eight unique passwords have
> been recovered without an earlier unresolved response or discovery failure. The only saved
> output is an owner-readable, gitignored `results.txt` containing those eight lines.
