from collections import deque
from time import monotonic

from visualping_crawler.extractor import ExtractionIncompleteError, ResponseExtractor
from visualping_crawler.models import (
    BrowserSession,
    BrowserSessionFailure,
    CrawlerConfig,
    CrawlResult,
    GapKind,
    NormalizedUrl,
    ScopeDecision,
)
from visualping_crawler.policy import classify_scope, normalize_url
from visualping_crawler.scanner import scan_surfaces


class CrawlLedger:
    def __init__(self, config: CrawlerConfig, extractor: ResponseExtractor | None = None) -> None:
        self.config = config
        self.frontier: deque[tuple[NormalizedUrl, int]] = deque()
        self.work: dict[str, dict[str, object]] = {}
        self.edges: list[dict[str, object]] = []
        self.responses: list[dict[str, object]] = []
        self.actions: list[dict[str, object]] = []
        self.attempts: list[dict[str, object]] = []
        self.redirects: list[dict[str, object]] = []
        self.gaps: list[dict[str, str]] = []
        self.tokens: set[bytes] = set()
        self.total_bytes = 0
        self._next_id = 1
        self._extractor = extractor or ResponseExtractor()

    def _id(self, prefix: str) -> str:
        value = f"{prefix}{self._next_id:06d}"
        self._next_id += 1
        return value

    def add_gap(self, kind: GapKind, work_id: str, reason: str) -> None:
        self.gaps.append(
            {"id": self._id("g"), "kind": kind.value, "work_id": work_id, "reason": reason}
        )

    def add_edge(self, source_id: str, target: str, method: str, disposition: str) -> None:
        if len(self.edges) >= self.config.limits.max_edges:
            self.add_gap(GapKind.LIMIT, source_id, "edge_limit")
            return
        self.edges.append(
            {
                "id": self._id("e"),
                "source_id": source_id,
                "target_url": target,
                "method": method,
                "disposition": disposition,
            }
        )

    def enqueue(self, url: NormalizedUrl, depth: int, source_id: str, method: str) -> None:
        existing = self.work.get(url.text)
        if existing is not None:
            self.add_edge(source_id, url.text, method, "duplicate")
            return
        if len(self.work) >= self.config.limits.max_urls:
            self.add_edge(source_id, url.text, method, "limit")
            self.add_gap(GapKind.LIMIT, source_id, "url_limit")
            return
        if depth > self.config.limits.max_depth:
            self.add_edge(source_id, url.text, method, "limit")
            self.add_gap(GapKind.LIMIT, source_id, "depth_limit")
            return
        work_id = self._id("w")
        self.work[url.text] = {
            "id": work_id,
            "url": url.text,
            "depth": depth,
            "status": "pending",
            "outcome": None,
        }
        self.add_edge(source_id, url.text, method, "accepted")
        self.frontier.append((url, depth))

    def record_response(self, response: object, work_id: str) -> None:
        response_id = self._id("r")
        response_work = self.work.get(response.url.text)
        if response_work is None:
            if len(self.work) >= self.config.limits.max_urls:
                self.add_gap(GapKind.LIMIT, work_id, "url_limit")
                self.add_edge(work_id, response.url.text, "browser_request", "limit_observed")
            else:
                response_work = {
                    "id": self._id("w"),
                    "url": response.url.text,
                    "depth": None,
                    "status": "terminal",
                    "outcome": "inspected" if response.body_complete else "incomplete",
                }
                self.work[response.url.text] = response_work
                self.add_edge(work_id, response.url.text, "browser_request", "observed")
        if response.body_complete and response.body is not None:
            self.total_bytes += len(response.body)
            if self.total_bytes > self.config.limits.max_total_bytes:
                self.add_gap(GapKind.LIMIT, work_id, "total_body_limit")
                complete = False
                body = None
            else:
                complete = True
                body = response.body
                self.tokens.update(
                    scan_surfaces([response.url.text.encode(), *response.header_values])
                )
                try:
                    self.tokens.update(self._extractor.extract(body, response.content_type))
                except ExtractionIncompleteError:
                    self.add_gap(GapKind.RESPONSE, work_id, "extraction_incomplete")
                    complete = False
                    body = None
        else:
            complete = False
            body = None
            self.add_gap(
                GapKind.RESPONSE,
                work_id,
                response.failure_category or "response_incomplete",
            )
        self.responses.append(
            {
                "id": response_id,
                "work_id": work_id,
                "url": response.url.text,
                "status": response.status,
                "resource_type": response.resource_type,
                "content_type": response.content_type,
                "byte_count": len(body) if body is not None else 0,
                "inspected": complete,
                "outcome": "inspected" if complete else "incomplete",
            }
        )
        if response.status in {300, 301, 302, 303, 307, 308}:
            if response.redirect_target is None:
                self.add_gap(GapKind.RESPONSE, work_id, "redirect_target_unavailable")
            else:
                self.redirects.append(
                    {
                        "id": self._id("d"),
                        "work_id": work_id,
                        "source_url": response.url.text,
                        "target_url": response.redirect_target.text,
                        "status": response.status,
                        "outcome": "scope_checked_by_interceptor",
                    }
                )

    def scan_rendered_surfaces(self, surfaces: tuple[bytes, ...], work_id: str) -> None:
        for surface in surfaces:
            if self.total_bytes + len(surface) > self.config.limits.max_total_bytes:
                self.add_gap(GapKind.LIMIT, work_id, "total_surface_limit")
                return
            self.total_bytes += len(surface)
            self.tokens.update(scan_surfaces([surface]))

    def artifact(self) -> dict[str, object]:
        all_work_terminal = all(item["status"] == "terminal" for item in self.work.values())
        all_responses_inspected = bool(self.responses) and all(
            item["inspected"] for item in self.responses
        )
        complete_candidate = (
            len(self.tokens) == 8
            and not self.gaps
            and not self.frontier
            and all_work_terminal
            and all_responses_inspected
        )
        return {
            "schema_version": 1,
            "status": "complete_candidate" if complete_candidate else "incomplete",
            "start_url": self.config.start_url.text,
            "limits": vars(self.config.limits),
            "work": list(self.work.values()),
            "edges": self.edges,
            "responses": self.responses,
            "actions": self.actions,
            "attempts": self.attempts,
            "redirects": self.redirects,
            "gaps": self.gaps,
            "pending_work": [item.text for item, _ in self.frontier],
            "tokens": sorted(value.decode("ascii") for value in self.tokens),
            "proof": {
                "token_count": len(self.tokens),
                "frontiers_empty": not self.frontier,
                "all_work_terminal": all_work_terminal,
                "all_responses_inspected": all_responses_inspected,
                "gap_count": len(self.gaps),
            },
        }


def run_crawl(
    config: CrawlerConfig,
    browser: BrowserSession,
    extractor: ResponseExtractor | None = None,
) -> CrawlResult:
    ledger = CrawlLedger(config, extractor)
    ledger.enqueue(config.start_url, 0, "root", "start")
    deadline = monotonic() + config.limits.wall_time_seconds
    while ledger.frontier:
        if monotonic() >= deadline:
            ledger.add_gap(GapKind.TIMEOUT, "run", "wall_time")
            break
        url, depth = ledger.frontier.popleft()
        work = ledger.work[url.text]
        work["status"] = "active"
        observation = None
        for attempt_number in range(1, config.limits.max_retries + 2):
            try:
                observation = browser.explore(url)
                ledger.attempts.append(
                    {
                        "id": ledger._id("t"),
                        "work_id": work["id"],
                        "number": attempt_number,
                        "outcome": "observed",
                    }
                )
                break
            except BrowserSessionFailure:
                ledger.attempts.append(
                    {
                        "id": ledger._id("t"),
                        "work_id": work["id"],
                        "number": attempt_number,
                        "outcome": "transient_failure",
                    }
                )
        if observation is None:
            work["status"] = "terminal"
            work["outcome"] = "failed"
            ledger.add_gap(GapKind.RETRY, str(work["id"]), "retry_exhausted")
            continue
        for response in observation.responses:
            ledger.record_response(response, str(work["id"]))
            if response.redirect_target is not None:
                ledger.enqueue(
                    response.redirect_target,
                    depth + 1,
                    str(work["id"]),
                    "redirect",
                )
            for reference in response.discovered_references:
                ledger.tokens.update(scan_surfaces([reference.encode("utf-8", errors="ignore")]))
                try:
                    target = normalize_url(reference, response.url)
                except Exception:
                    ledger.add_edge(str(work["id"]), "invalid", "resource_reference", "invalid")
                    continue
                decision = classify_scope(
                    target,
                    config.start_url.origin,
                    "GET",
                    allow_private_addresses=config.allow_private_addresses,
                )
                if decision == ScopeDecision.ALLOW:
                    ledger.enqueue(
                        target,
                        depth + 1,
                        str(work["id"]),
                        "resource_reference",
                    )
                else:
                    ledger.add_edge(
                        str(work["id"]),
                        target.text,
                        "resource_reference",
                        decision.value,
                    )
        ledger.scan_rendered_surfaces(observation.rendered_surfaces, str(work["id"]))
        for blocked_url, reason in observation.blocked:
            try:
                target = normalize_url(blocked_url)
                target_text = target.text
            except Exception:
                target_text = "invalid"
            ledger.add_edge(str(work["id"]), target_text, "browser_request", reason)
            if reason != ScopeDecision.OUT_OF_SCOPE.value:
                ledger.add_gap(GapKind.REQUEST, str(work["id"]), reason)
        reference_base = observation.settled_url or url
        for reference in observation.references:
            ledger.tokens.update(scan_surfaces([reference.encode("utf-8", errors="ignore")]))
            try:
                target = normalize_url(reference, reference_base)
            except Exception:
                ledger.add_edge(str(work["id"]), "invalid", "dom_reference", "invalid")
                continue
            decision = classify_scope(
                target,
                config.start_url.origin,
                "GET",
                allow_private_addresses=config.allow_private_addresses,
            )
            if decision == ScopeDecision.ALLOW:
                ledger.enqueue(target, depth + 1, str(work["id"]), "dom_reference")
            else:
                ledger.add_edge(str(work["id"]), target.text, "dom_reference", decision.value)
        for issue in observation.issues:
            ledger.add_gap(GapKind.INTERACTION, str(work["id"]), issue)
        for interaction in observation.interactions:
            action_id = ledger._id("a")
            outcome = "replayed" if interaction.successful else "failed"
            ledger.actions.append(
                {
                    "id": action_id,
                    "work_id": work["id"],
                    "selector": interaction.selector,
                    "status": "terminal",
                    "outcome": outcome,
                    "final_url": interaction.final_url,
                }
            )
            ledger.scan_rendered_surfaces(interaction.rendered_surfaces, action_id)
            if not interaction.successful:
                ledger.add_gap(
                    GapKind.INTERACTION,
                    action_id,
                    interaction.failure_category or "interaction_failed",
                )
                continue
            for reference in interaction.references:
                ledger.tokens.update(scan_surfaces([reference.encode("utf-8", errors="ignore")]))
                try:
                    target = normalize_url(reference, url)
                except Exception:
                    ledger.add_edge(action_id, "invalid", "interaction", "invalid")
                    continue
                decision = classify_scope(
                    target,
                    config.start_url.origin,
                    "GET",
                    allow_private_addresses=config.allow_private_addresses,
                )
                if decision == ScopeDecision.ALLOW:
                    ledger.enqueue(target, depth + 1, action_id, "interaction")
                else:
                    ledger.add_edge(action_id, target.text, "interaction", decision.value)
        work["status"] = "terminal"
        work["outcome"] = "inspected"
        if len(ledger.tokens) > 8:
            ledger.add_gap(GapKind.INVARIANT, str(work["id"]), "result_count_mismatch")
            break
        if len(ledger.tokens) == 8 and not ledger.gaps:
            for pending_url, _ in ledger.frontier:
                pending = ledger.work[pending_url.text]
                pending["status"] = "terminal"
                pending["outcome"] = "not_required_after_target"
            ledger.frontier.clear()
            break
    artifact = ledger.artifact()
    pending_count = len(ledger.frontier)
    all_work_terminal = all(item["status"] == "terminal" for item in ledger.work.values())
    all_responses_inspected = bool(ledger.responses) and all(
        item["inspected"] for item in ledger.responses
    )
    return CrawlResult(
        artifact=artifact,
        token_count=len(ledger.tokens),
        pending_count=pending_count,
        gap_count=len(ledger.gaps),
        all_work_terminal=all_work_terminal,
        all_responses_inspected=all_responses_inspected,
    )
