import pytest

from visualping_crawler.models import AuthorizedOrigin, ScopeDecision, UrlValidationError
from visualping_crawler.policy import classify_scope, normalize_url


def test_unit_url_001_normalizes_identity_noise() -> None:
    value = normalize_url("HTTPS://Example.COM:443/a/../b/?x=1#fragment")
    assert value.text == "https://example.com/b/?x=1"
    assert value.origin == AuthorizedOrigin("https", "example.com", 443)
    assert normalize_url(value.text) == value


def test_unit_url_002_preserves_query_and_nondefault_port() -> None:
    first = normalize_url("https://example.invalid:8443/a?x=1&x=2")
    second = normalize_url("https://example.invalid:8443/a?x=2&x=1")
    assert first != second
    assert first.text.endswith("?x=1&x=2")


@pytest.mark.parametrize("raw", ["", "ftp://example.invalid/", "https://u:p@example.invalid/"])
def test_unit_url_003_rejects_invalid_urls(raw: str) -> None:
    with pytest.raises(UrlValidationError):
        normalize_url(raw)


def test_unit_scope_001_exact_origin_and_method() -> None:
    allowed = normalize_url("https://example.invalid/a")
    denied = normalize_url("https://other.invalid/a")
    assert (
        classify_scope(allowed, allowed.origin, "GET", allow_private_addresses=False)
        == ScopeDecision.ALLOW
    )
    assert (
        classify_scope(denied, allowed.origin, "GET", allow_private_addresses=False)
        == ScopeDecision.OUT_OF_SCOPE
    )
    assert (
        classify_scope(allowed, allowed.origin, "POST", allow_private_addresses=False)
        == ScopeDecision.UNSAFE_METHOD
    )
