import re
from collections.abc import Iterable, Mapping

TOKEN_PATTERN = re.compile(rb"VISUALPING\{[0-9A-Fa-f]{16}\}")
_CSS_REFERENCE = re.compile(rb"url\(\s*['\"]?([^'\")\s]+)", re.IGNORECASE)
_CSS_IMPORT_REFERENCE = re.compile(rb"@import\s+(?:url\(\s*)?['\"]?([^'\"\)\s;]+)", re.IGNORECASE)
_SOURCE_REFERENCE = re.compile(rb"(?:sourceMappingURL|sourceURL)\s*=\s*([^\s*]+)")
_CODE_RESOURCE_REFERENCE = re.compile(
    rb"(?:serviceWorker\s*\.\s*register|new\s+(?:Shared)?Worker|importScripts|fetch)"
    rb"\s*\(\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)
_DYNAMIC_IMPORT_REFERENCE = re.compile(
    rb"(?<![A-Za-z0-9_$])import\s*\(\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)
_JSON_REFERENCE = re.compile(rb'"(?:href|src|url|start_url)"\s*:\s*"([^"\\]+)"', re.IGNORECASE)
_LINK_REFERENCE = re.compile(r"<([^<>]+)>")
_REFRESH_REFERENCE = re.compile(r"(?:^|;)\s*url\s*=\s*([^;]+)", re.IGNORECASE)


def is_token_bytes(value: bytes) -> bool:
    return TOKEN_PATTERN.fullmatch(value) is not None


def scan_surfaces(surfaces: Iterable[bytes]) -> frozenset[bytes]:
    matches: set[bytes] = set()
    for surface in surfaces:
        matches.update(match.group(0) for match in TOKEN_PATTERN.finditer(surface))
    return frozenset(matches)


def extract_resource_references(
    body: bytes,
    headers: Mapping[str, str],
    *,
    limit: int,
) -> tuple[str, ...]:
    """Extract bounded, explicitly declared references from non-HTML response surfaces."""
    references: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        candidate = value.strip().strip("'\"")
        if candidate and candidate not in seen and len(references) < limit:
            seen.add(candidate)
            references.append(candidate)

    normalized_headers = {name.lower(): value for name, value in headers.items()}
    for match in _LINK_REFERENCE.finditer(normalized_headers.get("link", "")):
        add(match.group(1))
    for name in ("sourcemap", "x-sourcemap", "content-location"):
        value = normalized_headers.get(name)
        if value:
            add(value)
    refresh = normalized_headers.get("refresh")
    if refresh:
        match = _REFRESH_REFERENCE.search(refresh)
        if match:
            add(match.group(1))

    content_type = normalized_headers.get("content-type", "").lower()
    patterns: tuple[re.Pattern[bytes], ...] = ()
    if "css" in content_type:
        patterns = (_CSS_REFERENCE, _CSS_IMPORT_REFERENCE, _SOURCE_REFERENCE)
    elif "javascript" in content_type or "ecmascript" in content_type:
        patterns = (_SOURCE_REFERENCE, _CODE_RESOURCE_REFERENCE, _DYNAMIC_IMPORT_REFERENCE)
    elif content_type.startswith(("text/html", "application/xhtml")):
        patterns = (_CODE_RESOURCE_REFERENCE, _DYNAMIC_IMPORT_REFERENCE)
    elif "json" in content_type or "manifest" in content_type:
        patterns = (_JSON_REFERENCE,)
    for pattern in patterns:
        for match in pattern.finditer(body):
            add(match.group(1).decode("utf-8", errors="ignore"))
            if len(references) >= limit:
                break
    return tuple(references)


class IncrementalTokenScanner:
    _OVERLAP_BYTES = 27

    def __init__(self) -> None:
        self._tail = b""
        self._matches: set[bytes] = set()

    def feed(self, chunk: bytes) -> None:
        combined = self._tail + chunk
        self._matches.update(match.group(0) for match in TOKEN_PATTERN.finditer(combined))
        self._tail = combined[-self._OVERLAP_BYTES :]

    def finish(self) -> frozenset[bytes]:
        return frozenset(self._matches)
