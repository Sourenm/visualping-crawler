import ipaddress
import posixpath
from urllib.parse import SplitResult, urljoin, urlsplit, urlunsplit

from visualping_crawler.models import (
    AuthorizedOrigin,
    NormalizedUrl,
    ScopeDecision,
    UrlValidationError,
)

_CONTROL_CHARACTERS = frozenset(chr(value) for value in range(32)) | {chr(127)}


def _normalized_path(path: str) -> str:
    if not path:
        return "/"
    had_trailing_slash = path.endswith("/")
    normalized = posixpath.normpath(path)
    if not normalized.startswith("/"):
        normalized = f"/{normalized}"
    if had_trailing_slash and normalized != "/":
        normalized = f"{normalized}/"
    return normalized


def normalize_url(raw: str, base: NormalizedUrl | None = None) -> NormalizedUrl:
    if not raw or any(character in raw for character in _CONTROL_CHARACTERS):
        raise UrlValidationError("URL is empty or contains control characters")
    absolute = urljoin(base.text if base else "", raw)
    try:
        parsed = urlsplit(absolute)
        port = parsed.port
    except ValueError as error:
        raise UrlValidationError("URL is malformed") from error
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise UrlValidationError("URL scheme is unsupported")
    if parsed.username is not None or parsed.password is not None:
        raise UrlValidationError("URL userinfo is forbidden")
    if not parsed.hostname:
        raise UrlValidationError("URL host is required")
    try:
        host = parsed.hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as error:
        raise UrlValidationError("URL host is invalid") from error
    effective_port = port or (443 if scheme == "https" else 80)
    default_port = (scheme == "https" and effective_port == 443) or (
        scheme == "http" and effective_port == 80
    )
    display_host = f"[{host}]" if ":" in host else host
    netloc = display_host if default_port else f"{display_host}:{effective_port}"
    normalized = SplitResult(
        scheme=scheme,
        netloc=netloc,
        path=_normalized_path(parsed.path),
        query=parsed.query,
        fragment="",
    )
    return NormalizedUrl(
        text=urlunsplit(normalized),
        origin=AuthorizedOrigin(scheme=scheme, host=host, port=effective_port),
    )


def is_special_address(host: str) -> bool:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return not address.is_global


def classify_scope(
    url: NormalizedUrl,
    authorized_origin: AuthorizedOrigin,
    method: str,
    *,
    allow_private_addresses: bool,
) -> ScopeDecision:
    if url.origin != authorized_origin:
        return ScopeDecision.OUT_OF_SCOPE
    if method.upper() not in {"GET", "HEAD"}:
        return ScopeDecision.UNSAFE_METHOD
    if not allow_private_addresses and is_special_address(url.origin.host):
        return ScopeDecision.SPECIAL_ADDRESS
    return ScopeDecision.ALLOW
