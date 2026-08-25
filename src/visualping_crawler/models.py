from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Protocol


class ConfigurationError(ValueError):
    """A sanitized configuration boundary error."""


class UrlValidationError(ValueError):
    """A sanitized URL boundary error."""


class InvariantError(RuntimeError):
    """The crawl ledger received an illegal transition."""


class BrowserSessionFailure(RuntimeError):
    """A sanitized, retryable browser exploration failure."""


@dataclass(frozen=True, repr=False)
class BasicAuthCredentials:
    username: str = field(repr=False)
    password: str = field(repr=False)

    def __post_init__(self) -> None:
        if not self.username or not self.password:
            raise ConfigurationError("credentials must be a complete non-empty pair")

    def __repr__(self) -> str:
        return "BasicAuthCredentials(<redacted>)"

    __str__ = __repr__


@dataclass(frozen=True)
class AuthorizedOrigin:
    scheme: str
    host: str
    port: int


@dataclass(frozen=True, repr=False)
class NormalizedUrl:
    text: str = field(repr=False)
    origin: AuthorizedOrigin

    def __repr__(self) -> str:
        return "NormalizedUrl(<redacted>)"

    __str__ = __repr__


@dataclass(frozen=True)
class CrawlLimits:
    max_urls: int = 1024
    max_edges: int = 32_768
    max_actions_per_page: int = 64
    max_depth: int = 16
    max_redirects: int = 10
    max_retries: int = 2
    max_body_bytes: int = 8 * 1024 * 1024
    max_total_bytes: int = 256 * 1024 * 1024
    request_timeout_ms: int = 15_000
    settle_timeout_ms: int = 250
    wall_time_seconds: int = 600

    def __post_init__(self) -> None:
        maximums = {
            "max_urls": 100_000,
            "max_edges": 1_000_000,
            "max_actions_per_page": 1_024,
            "max_depth": 10_000,
            "max_redirects": 100,
            "max_retries": 10,
            "max_body_bytes": 64 * 1024 * 1024,
            "max_total_bytes": 1024 * 1024 * 1024,
            "request_timeout_ms": 60_000,
            "settle_timeout_ms": 10_000,
            "wall_time_seconds": 3_600,
        }
        for name, value in vars(self).items():
            if value <= 0:
                raise ConfigurationError(f"{name} must be positive")
            if value > maximums[name]:
                raise ConfigurationError(f"{name} exceeds the supported maximum")


@dataclass(frozen=True, repr=False)
class CrawlerConfig:
    start_url: NormalizedUrl = field(repr=False)
    credentials: BasicAuthCredentials = field(repr=False)
    output_path: Path = field(repr=False)
    limits: CrawlLimits
    allow_http: bool = False
    allow_private_addresses: bool = False

    def __repr__(self) -> str:
        return "CrawlerConfig(<redacted>)"

    __str__ = __repr__


class ScopeDecision(StrEnum):
    ALLOW = "allow"
    OUT_OF_SCOPE = "out_of_scope"
    UNSAFE_METHOD = "unsafe_method"
    SPECIAL_ADDRESS = "special_address"


class WorkKind(StrEnum):
    URL = "url"
    PAGE = "page"
    ACTION = "action"


class WorkStatus(StrEnum):
    PENDING = "pending"
    ACTIVE = "active"
    TERMINAL = "terminal"


class OutcomeKind(StrEnum):
    INSPECTED = "inspected"
    EXCLUDED = "excluded"
    FAILED = "failed"
    INCOMPLETE = "incomplete"
    UNSUPPORTED = "unsupported"
    CANCELLED = "cancelled"
    LIMIT_REACHED = "limit_reached"


class GapKind(StrEnum):
    REQUEST = "request"
    RESPONSE = "response"
    INTERACTION = "interaction"
    LIMIT = "limit"
    TIMEOUT = "timeout"
    RETRY = "retry"
    INVARIANT = "invariant"
    CLEANUP = "cleanup"


@dataclass(frozen=True)
class DiscoveryGap:
    gap_id: str
    kind: GapKind
    work_id: str
    reason: str


@dataclass(frozen=True, repr=False)
class TokenValue:
    raw: bytes = field(repr=False)

    def __post_init__(self) -> None:
        from visualping_crawler.scanner import is_token_bytes

        if not is_token_bytes(self.raw):
            raise ValueError("invalid token value")

    def __repr__(self) -> str:
        return "TokenValue(<redacted>)"

    __str__ = __repr__


@dataclass(frozen=True)
class CompletionFacts:
    token_count: int
    frontiers_empty: bool
    all_work_terminal: bool
    all_responses_inspected: bool
    gap_count: int
    cleanup_complete: bool
    artifact_durable: bool

    @property
    def successful(self) -> bool:
        return (
            self.token_count == 8
            and self.frontiers_empty
            and self.all_work_terminal
            and self.all_responses_inspected
            and self.gap_count == 0
            and self.cleanup_complete
            and self.artifact_durable
        )


@dataclass(frozen=True, repr=False)
class ObservedResponse:
    url: NormalizedUrl = field(repr=False)
    status: int
    resource_type: str
    header_values: tuple[bytes, ...] = field(repr=False)
    body: bytes | None = field(repr=False)
    body_complete: bool
    failure_category: str | None = None
    redirect_target: NormalizedUrl | None = field(default=None, repr=False)
    discovered_references: tuple[str, ...] = field(default=(), repr=False)
    content_type: str = ""


@dataclass(frozen=True, repr=False)
class InteractionObservation:
    selector: str = field(repr=False)
    references: tuple[str, ...] = field(repr=False)
    rendered_surfaces: tuple[bytes, ...] = field(default=(), repr=False)
    final_url: str | None = field(default=None, repr=False)
    successful: bool = True
    failure_category: str | None = None


@dataclass(frozen=True, repr=False)
class BrowserObservation:
    requested_url: NormalizedUrl = field(repr=False)
    responses: tuple[ObservedResponse, ...] = field(repr=False)
    references: tuple[str, ...] = field(repr=False)
    blocked: tuple[tuple[str, str], ...] = field(repr=False)
    rendered_surfaces: tuple[bytes, ...] = field(default=(), repr=False)
    interactions: tuple[InteractionObservation, ...] = field(default=(), repr=False)
    issues: tuple[str, ...] = ()
    settled_url: NormalizedUrl | None = field(default=None, repr=False)


class BrowserSession(Protocol):
    def explore(self, url: NormalizedUrl) -> BrowserObservation: ...


@dataclass(frozen=True, repr=False)
class CrawlResult:
    artifact: dict[str, object] = field(repr=False)
    token_count: int
    pending_count: int
    gap_count: int
    all_work_terminal: bool
    all_responses_inspected: bool

    def completion_facts(
        self, *, cleanup_complete: bool, artifact_durable: bool
    ) -> CompletionFacts:
        return CompletionFacts(
            token_count=self.token_count,
            frontiers_empty=self.pending_count == 0,
            all_work_terminal=self.all_work_terminal,
            all_responses_inspected=self.all_responses_inspected,
            gap_count=self.gap_count,
            cleanup_complete=cleanup_complete,
            artifact_durable=artifact_durable,
        )
