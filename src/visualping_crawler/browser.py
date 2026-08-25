import base64
import socket
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager
from ipaddress import ip_address
from time import monotonic
from types import TracebackType

from playwright.sync_api import (
    APIResponse,
    Browser,
    BrowserContext,
    Playwright,
    sync_playwright,
)

from visualping_crawler.models import (
    BrowserObservation,
    BrowserSessionFailure,
    CrawlerConfig,
    InteractionObservation,
    NormalizedUrl,
    ObservedResponse,
    ScopeDecision,
)
from visualping_crawler.policy import classify_scope, normalize_url
from visualping_crawler.scanner import extract_resource_references


class BrowserOperationError(BrowserSessionFailure):
    """A browser operation failed; its message is safe for ordinary output."""


def _resolved_addresses_are_allowed(host: str, *, allow_private: bool) -> bool:
    if allow_private:
        return True
    try:
        addresses = {item[4][0] for item in socket.getaddrinfo(host, None)}
    except OSError:
        return False
    return bool(addresses) and all(ip_address(value).is_global for value in addresses)


class PlaywrightBrowser(AbstractContextManager["PlaywrightBrowser"]):
    def __init__(self, config: CrawlerConfig) -> None:
        self._config = config
        self._playwright: Playwright | None = None
        self._browser: Browser | None = None
        self._context: BrowserContext | None = None
        self._blocked: list[tuple[str, str]] = []
        self._active_responses: list[ObservedResponse] | None = None
        self._request_count = 0
        self._request_limit_reported = False
        self._deadline: float | None = None
        credential_bytes = f"{config.credentials.username}:{config.credentials.password}".encode()
        self._authorization = "Basic " + base64.b64encode(credential_bytes).decode("ascii")

    def __enter__(self) -> "PlaywrightBrowser":
        try:
            self._playwright = sync_playwright().start()
            self._browser = self._playwright.chromium.launch(headless=True)
            self._context = self._browser.new_context(
                accept_downloads=False,
                service_workers="block",
            )
            self._context.set_default_timeout(self._config.limits.request_timeout_ms)
            self._context.route("**/*", self._route_request)
            self._context.route_web_socket("**/*", self._block_websocket)
            self._deadline = monotonic() + self._config.limits.wall_time_seconds
        except Exception as error:
            self.__exit__(type(error), error, error.__traceback__)
            raise BrowserOperationError("browser startup failed") from error
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        cleanup_error: Exception | None = None
        for resource in (self._context, self._browser, self._playwright):
            if resource is None:
                continue
            try:
                resource.close() if not isinstance(resource, Playwright) else resource.stop()
            except Exception as error:
                cleanup_error = error
        self._context = None
        self._browser = None
        self._playwright = None
        self._deadline = None
        if cleanup_error is not None and exc_value is None:
            raise BrowserOperationError("browser cleanup failed") from cleanup_error

    def _timeout_ms(self) -> int:
        if self._deadline is None:
            return self._config.limits.request_timeout_ms
        remaining_ms = int((self._deadline - monotonic()) * 1000)
        if remaining_ms <= 0:
            raise BrowserOperationError("browser wall-time limit reached")
        return min(self._config.limits.request_timeout_ms, remaining_ms)

    def _block_websocket(self, web_socket: object) -> None:
        self._blocked.append((web_socket.url, "unsupported_websocket"))
        web_socket.close()

    def _route_request(self, route: object) -> None:
        request = route.request
        if self._request_count >= self._config.limits.max_edges:
            if not self._request_limit_reported:
                self._blocked.append((request.url, "request_limit"))
                self._request_limit_reported = True
            route.abort("blockedbyclient")
            return
        self._request_count += 1
        try:
            normalized = normalize_url(request.url)
            decision = classify_scope(
                normalized,
                self._config.start_url.origin,
                request.method,
                allow_private_addresses=self._config.allow_private_addresses,
            )
            if decision == ScopeDecision.ALLOW and not _resolved_addresses_are_allowed(
                normalized.origin.host,
                allow_private=self._config.allow_private_addresses,
            ):
                decision = ScopeDecision.SPECIAL_ADDRESS
        except Exception:
            decision = ScopeDecision.OUT_OF_SCOPE
            normalized = None
        if decision != ScopeDecision.ALLOW:
            self._blocked.append((request.url, decision.value))
            route.abort("blockedbyclient")
            return
        headers = {
            name: value
            for name, value in request.headers.items()
            if name.lower() != "authorization"
        }
        headers["Authorization"] = self._authorization
        try:
            current = normalized
            for redirect_count in range(self._config.limits.max_redirects + 1):
                fetched = route.fetch(
                    url=current.text,
                    headers=headers,
                    max_redirects=0,
                    timeout=self._timeout_ms(),
                )
                if self._active_responses is not None:
                    self._active_responses.append(
                        self._capture_fetched_response(fetched, current, request.resource_type)
                    )
                if fetched.status not in {300, 301, 302, 303, 307, 308}:
                    route.fulfill(response=fetched)
                    return
                location = fetched.headers.get("location")
                if not location:
                    self._blocked.append((current.text, "redirect_target_unavailable"))
                    route.abort("failed")
                    return
                target = normalize_url(location, current)
                decision = classify_scope(
                    target,
                    self._config.start_url.origin,
                    request.method,
                    allow_private_addresses=self._config.allow_private_addresses,
                )
                if decision == ScopeDecision.ALLOW and not _resolved_addresses_are_allowed(
                    target.origin.host,
                    allow_private=self._config.allow_private_addresses,
                ):
                    decision = ScopeDecision.SPECIAL_ADDRESS
                if decision != ScopeDecision.ALLOW:
                    self._blocked.append((target.text, decision.value))
                    route.abort("blockedbyclient")
                    return
                if redirect_count >= self._config.limits.max_redirects:
                    self._blocked.append((target.text, "redirect_limit"))
                    route.abort("failed")
                    return
                if self._request_count >= self._config.limits.max_edges:
                    self._blocked.append((target.text, "request_limit"))
                    route.abort("blockedbyclient")
                    return
                self._request_count += 1
                current = target
        except Exception:
            self._blocked.append((request.url, "transport_failure"))
            route.abort("failed")

    def _capture_fetched_response(
        self,
        response: APIResponse,
        normalized: NormalizedUrl,
        resource_type: str,
    ) -> ObservedResponse:
        return self._capture_response_parts(
            normalized,
            response.status,
            resource_type,
            response.headers,
            response.body,
        )

    def _capture_response_parts(
        self,
        normalized: NormalizedUrl,
        status: int,
        resource_type: str,
        headers: dict[str, str],
        body_reader: Callable[[], bytes],
    ) -> ObservedResponse:
        try:
            header_values = tuple(
                value.encode("utf-8", errors="surrogatepass") for value in headers.values()
            )
            declared_length = headers.get("content-length")
            redirect_target = None
            if 300 <= status < 400 and headers.get("location"):
                redirect_target = normalize_url(headers["location"], normalized)
            exceeds_body_limit = (
                declared_length is not None
                and int(declared_length) > self._config.limits.max_body_bytes
            )
            if exceeds_body_limit:
                return ObservedResponse(
                    normalized,
                    status,
                    resource_type,
                    header_values,
                    None,
                    False,
                    "body_limit",
                )
            body = body_reader()
            if len(body) > self._config.limits.max_body_bytes:
                return ObservedResponse(
                    normalized,
                    status,
                    resource_type,
                    header_values,
                    None,
                    False,
                    "body_limit",
                )
            return ObservedResponse(
                normalized,
                status,
                resource_type,
                header_values,
                body,
                True,
                redirect_target=redirect_target,
                discovered_references=extract_resource_references(
                    body,
                    headers,
                    limit=self._config.limits.max_edges,
                ),
                content_type=headers.get("content-type", ""),
            )
        except Exception:
            return ObservedResponse(
                normalized,
                status,
                resource_type,
                (),
                None,
                False,
                "body_unavailable",
            )

    def _references(self, page: object) -> tuple[tuple[str, ...], bool]:
        references = page.eval_on_selector_all(
            "[href], [src], [srcset], [poster], [data]",
            """
            (elements, limit) => elements.flatMap(element => {
                const values = [];
                for (const name of ['href', 'src', 'poster', 'data']) {
                    const value = element.getAttribute(name);
                    if (value) {
                        try { values.push(new URL(value, document.baseURI).href); }
                        catch { values.push(value); }
                    }
                }
                const srcset = element.getAttribute('srcset');
                if (srcset) {
                    for (const item of srcset.split(',')) {
                        const value = item.trim().split(/\\s+/)[0];
                        if (value) {
                            try { values.push(new URL(value, document.baseURI).href); }
                            catch { values.push(value); }
                        }
                    }
                }
                return values;
            }).slice(0, limit + 1)
            """,
            self._config.limits.max_edges,
        )
        if not isinstance(references, Sequence) or isinstance(references, str):
            return (), False
        values = tuple(value for value in references if isinstance(value, str))
        limit = self._config.limits.max_edges
        return values[:limit], len(values) > limit

    def _page_references(self, page: object) -> tuple[tuple[str, ...], bool]:
        surfaces = tuple(getattr(page, "frames", ())) or (page,)
        collected: list[str] = []
        overflow = False
        for surface in surfaces:
            values, surface_overflow = self._references(surface)
            collected.extend(values)
            overflow = overflow or surface_overflow
            if len(collected) > self._config.limits.max_edges:
                overflow = True
                break
        limit = self._config.limits.max_edges
        return tuple(collected[:limit]), overflow

    def _page_rendered_surfaces(self, page: object) -> tuple[tuple[bytes, ...], bool]:
        frames = tuple(getattr(page, "frames", ())) or (page,)
        collected: list[bytes] = []
        total_bytes = 0
        overflow = False
        for frame in frames:
            remaining_count = self._config.limits.max_edges - len(collected)
            remaining_characters = self._config.limits.max_body_bytes - total_bytes
            if remaining_count <= 0 or remaining_characters <= 0:
                overflow = True
                break
            try:
                result = frame.evaluate(
                    """
                    ({maxCharacters, maxSurfaces}) => {
                        const values = [];
                        let characters = 0;
                        let overflow = false;
                        const add = value => {
                            if (typeof value !== 'string') return;
                            if (values.length >= maxSurfaces) {
                                overflow = true;
                                return;
                            }
                            const remaining = maxCharacters - characters;
                            if (value.length > remaining) {
                                if (remaining > 0) values.push(value.slice(0, remaining));
                                characters = maxCharacters;
                                overflow = true;
                                return;
                            }
                            values.push(value);
                            characters += value.length;
                        };
                        add(document.documentElement?.outerHTML || '');
                        const roots = [document];
                        for (let index = 0; index < roots.length; index += 1) {
                            for (const element of roots[index].querySelectorAll('*')) {
                                if (!element.shadowRoot) continue;
                                add(element.shadowRoot.innerHTML);
                                roots.push(element.shadowRoot);
                            }
                        }
                        for (const name of ['localStorage', 'sessionStorage']) {
                            try {
                                const storage = window[name];
                                for (const key of Object.keys(storage).sort()) {
                                    add(key);
                                    add(storage.getItem(key));
                                }
                            } catch {}
                        }
                        return {values, overflow};
                    }
                    """,
                    {
                        "maxCharacters": remaining_characters,
                        "maxSurfaces": remaining_count,
                    },
                )
            except Exception:
                overflow = True
                continue
            if not isinstance(result, dict) or not isinstance(result.get("values"), list):
                overflow = True
                continue
            overflow = overflow or result.get("overflow") is True
            for value in result["values"]:
                if not isinstance(value, str):
                    overflow = True
                    continue
                encoded = value.encode("utf-8", errors="surrogatepass")
                remaining_bytes = self._config.limits.max_body_bytes - total_bytes
                if len(encoded) > remaining_bytes:
                    collected.append(encoded[:remaining_bytes])
                    total_bytes += remaining_bytes
                    overflow = True
                    break
                collected.append(encoded)
                total_bytes += len(encoded)
        return tuple(collected), overflow

    def _interaction_selectors(self, page: object) -> tuple[tuple[str, ...], bool]:
        candidates = page.eval_on_selector_all(
            "*",
            """
            (elements, limit) => {
                const unsafe = new RegExp(
                    'delete|remove|logout|sign out|purchase|buy|checkout|'
                    + 'submit|save|upload|download',
                    'i',
                );
                const selector = element => {
                    const parts = [];
                    for (
                        let node = element;
                        node && node.nodeType === Node.ELEMENT_NODE;
                        node = node.parentElement
                    ) {
                        const tag = node.localName;
                        const siblings = node.parentElement
                            ? [...node.parentElement.children].filter(
                                item => item.localName === tag
                            )
                            : [node];
                        parts.unshift(`${tag}:nth-of-type(${siblings.indexOf(node) + 1})`);
                        if (node === document.documentElement) break;
                    }
                    return parts.join(' > ');
                };
                return elements.filter(element => {
                    const style = getComputedStyle(element);
                    const rect = element.getBoundingClientRect();
                    const visible = style.visibility !== 'hidden' && style.display !== 'none'
                        && rect.width > 0 && rect.height > 0;
                    const excluded = element.matches(
                        ':disabled, input, select, textarea'
                    );
                    if (!visible || excluded) return false;
                    const isSafeFormButton = element.matches('button[type=button]');
                    if (element.closest('form') && !isSafeFormButton) return false;
                    const href = element.matches('a')
                        ? (element.getAttribute('href') || '').trim()
                        : null;
                    const placeholderAnchor = href !== null && (
                        !href || href.startsWith('#')
                        || href.toLowerCase().startsWith('javascript:')
                    );
                    const semantic = element.matches(
                        'button, [role=button], [role=link], [onclick], [tabindex]'
                    );
                    const pointer = style.cursor === 'pointer';
                    if (!semantic && !placeholderAnchor && !pointer) return false;
                    if (href !== null && !placeholderAnchor && !element.hasAttribute('onclick')) {
                        return false;
                    }
                    const label = element.innerText
                        || element.getAttribute('aria-label') || '';
                    return !unsafe.test(label);
                }).map(selector).slice(0, limit + 1);
            }
            """,
            self._config.limits.max_actions_per_page,
        )
        if not isinstance(candidates, Sequence) or isinstance(candidates, str):
            return (), False
        selectors = tuple(value for value in candidates if isinstance(value, str))
        limit = self._config.limits.max_actions_per_page
        return selectors[:limit], len(selectors) > limit

    @staticmethod
    def _synchronize_page_url(
        page: object,
        responses: Sequence[ObservedResponse],
        fallback: NormalizedUrl,
    ) -> NormalizedUrl:
        terminal = next(
            (
                response.url
                for response in reversed(responses)
                if response.resource_type == "document"
            ),
            fallback,
        )
        try:
            current = normalize_url(page.url)
        except Exception:
            current = fallback
        if current.text != terminal.text:
            page.evaluate("url => history.replaceState(null, '', url)", terminal.text)
        return terminal

    @staticmethod
    def _is_html_document(responses: Sequence[ObservedResponse]) -> bool:
        terminal = next(
            (response for response in reversed(responses) if response.resource_type == "document"),
            None,
        )
        if terminal is None or not terminal.content_type:
            return True
        return terminal.content_type.lower().startswith(("text/html", "application/xhtml"))

    def _replay_interaction(self, url: NormalizedUrl, selector: str) -> InteractionObservation:
        if self._context is None:
            return InteractionObservation(
                selector, (), successful=False, failure_category="context_closed"
            )
        page = self._context.new_page()
        popup_pages: list[object] = []
        try:
            load_start = len(self._active_responses or ())
            page.goto(
                url.text,
                wait_until="load",
                timeout=self._timeout_ms(),
            )
            page.wait_for_timeout(self._config.limits.settle_timeout_ms)
            load_responses = (self._active_responses or [])[load_start:]
            self._synchronize_page_url(page, load_responses, url)
            response_start = len(self._active_responses or ())
            existing_pages = tuple(getattr(self._context, "pages", ()))
            page.locator(selector).click(timeout=self._timeout_ms())
            page.wait_for_timeout(self._config.limits.settle_timeout_ms)
            action_responses = (self._active_responses or [])[response_start:]
            action_terminal = self._synchronize_page_url(page, action_responses, url)
            popup_pages = [
                candidate
                for candidate in getattr(self._context, "pages", ())
                if candidate not in existing_pages and candidate is not page
            ]
            references_list: list[str] = []
            rendered_list: list[bytes] = []
            overflow = False
            rendered_overflow = False
            for candidate in (page, *popup_pages):
                values, candidate_overflow = self._page_references(candidate)
                references_list.extend(values)
                references_list.append(candidate.url)
                overflow = overflow or candidate_overflow
                rendered, candidate_rendered_overflow = self._page_rendered_surfaces(candidate)
                rendered_list.extend(rendered)
                rendered_overflow = rendered_overflow or candidate_rendered_overflow
            limit = self._config.limits.max_edges
            overflow = overflow or len(references_list) > limit
            references = tuple(references_list[:limit])
            if overflow or rendered_overflow:
                return InteractionObservation(
                    selector,
                    references,
                    rendered_surfaces=tuple(rendered_list),
                    final_url=page.url,
                    successful=False,
                    failure_category=(
                        "rendered_surface_limit" if rendered_overflow else "reference_limit"
                    ),
                )
            final_url = action_terminal.text
            references = (*references, final_url)
            return InteractionObservation(
                selector,
                references,
                rendered_surfaces=tuple(rendered_list),
                final_url=final_url,
            )
        except Exception:
            return InteractionObservation(
                selector,
                (),
                successful=False,
                failure_category="interaction_failed",
            )
        finally:
            for popup in popup_pages:
                popup.close()
            page.close()

    def explore(self, url: NormalizedUrl) -> BrowserObservation:
        if self._context is None:
            raise BrowserOperationError("browser session is not open")
        page = self._context.new_page()
        responses: list[ObservedResponse] = []
        self._active_responses = responses
        blocked_start = len(self._blocked)
        try:
            page.goto(
                url.text,
                wait_until="load",
                timeout=self._timeout_ms(),
            )
            page.wait_for_timeout(self._config.limits.settle_timeout_ms)
            settled_url = self._synchronize_page_url(page, responses, url)
            if self._is_html_document(responses):
                references, reference_overflow = self._page_references(page)
                rendered_surfaces, rendered_overflow = self._page_rendered_surfaces(page)
                selectors, overflow = self._interaction_selectors(page)
            else:
                references, reference_overflow = (), False
                rendered_surfaces, rendered_overflow = (), False
                selectors, overflow = (), False
            interactions = tuple(self._replay_interaction(url, selector) for selector in selectors)
            return BrowserObservation(
                requested_url=url,
                responses=tuple(responses),
                references=references,
                blocked=tuple(self._blocked[blocked_start:]),
                rendered_surfaces=rendered_surfaces,
                interactions=interactions,
                issues=tuple(
                    issue
                    for issue, present in (
                        ("action_limit", overflow),
                        ("reference_limit", reference_overflow),
                        ("rendered_surface_limit", rendered_overflow),
                    )
                    if present
                ),
                settled_url=settled_url,
            )
        except Exception as error:
            terminal = next(
                (
                    response
                    for response in reversed(responses)
                    if response.url.text == url.text and response.body_complete
                ),
                None,
            )
            if (
                terminal is not None
                and terminal.content_type
                and not terminal.content_type.lower().startswith(("text/html", "application/xhtml"))
            ):
                return BrowserObservation(
                    requested_url=url,
                    responses=tuple(responses),
                    references=(),
                    blocked=tuple(self._blocked[blocked_start:]),
                    settled_url=url,
                )
            raise BrowserOperationError("browser exploration failed") from error
        finally:
            self._active_responses = None
            page.close()
