from visualping_crawler.scanner import (
    IncrementalTokenScanner,
    extract_resource_references,
    is_token_bytes,
    scan_surfaces,
)


def _synthetic_match(character: bytes = b"a") -> bytes:
    return b"VISUAL" + b"PING" + b"{" + character * 16 + b"}"


def test_unit_scan_001_exact_matches_are_deduplicated() -> None:
    value = _synthetic_match()
    assert scan_surfaces([b"prefix" + value, value + b"suffix"]) == frozenset({value})


def test_unit_scan_002_rejects_near_matches() -> None:
    assert not is_token_bytes(_synthetic_match()[:-2] + b"}")
    assert not is_token_bytes(b"visualPING{" + b"a" * 16 + b"}")
    assert scan_surfaces([b"VISUALPING{" + b"g" * 16 + b"}"]) == frozenset()


def test_unit_scan_003_detects_every_chunk_split() -> None:
    value = _synthetic_match(b"B")
    for split in range(len(value) + 1):
        scanner = IncrementalTokenScanner()
        scanner.feed(value[:split])
        scanner.feed(value[split:])
        assert scanner.finish() == frozenset({value})


def test_unit_disc_001_extracts_bounded_declared_non_html_references() -> None:
    references = extract_resource_references(
        b"body{background:url('/image.bin')}/*# sourceMappingURL=/style.map */",
        {"Content-Type": "text/css", "Link": "</header.bin>; rel=preload"},
        limit=2,
    )
    assert references == ("/header.bin", "/image.bin")

    assert extract_resource_references(
        b'{"start_url":"/start","src":"/icon"}',
        {"content-type": "application/manifest+json"},
        limit=4,
    ) == ("/start", "/icon")

    assert extract_resource_references(
        b"//# sourceMappingURL=/script.map",
        {"content-type": "application/javascript", "Refresh": "0; url=/refresh"},
        limit=4,
    ) == ("/refresh", "/script.map")


def test_unit_disc_004_extracts_declared_response_metadata_resources() -> None:
    assert extract_resource_references(
        b"body{}",
        {
            "content-type": "text/css",
            "SourceMap": "/primary.map",
            "X-SourceMap": "/fallback.map",
            "Content-Location": "/canonical.css",
        },
        limit=3,
    ) == ("/primary.map", "/fallback.map", "/canonical.css")


def test_unit_disc_005_extracts_declared_code_and_css_resources() -> None:
    javascript = b"""
        navigator.serviceWorker.register('/worker.js');
        const worker = new Worker("/background.js");
        importScripts('/dependency.js');
        fetch('/payload.bin');
        import('/module.js');
    """
    assert extract_resource_references(
        javascript,
        {"content-type": "application/javascript"},
        limit=8,
    ) == (
        "/worker.js",
        "/background.js",
        "/dependency.js",
        "/payload.bin",
        "/module.js",
    )
    assert extract_resource_references(
        b"@import '/theme.css'; body { background: url('/image.png') }",
        {"content-type": "text/css"},
        limit=8,
    ) == ("/image.png", "/theme.css")
    assert extract_resource_references(
        b"<script>navigator.serviceWorker.register('/worker.js')</script>",
        {"content-type": "text/html"},
        limit=8,
    ) == ("/worker.js",)
