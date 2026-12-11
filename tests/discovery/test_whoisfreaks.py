from __future__ import annotations

import asyncio
import contextlib
from typing import TYPE_CHECKING, Any

import pytest
from aiohttp import ClientSession, web

from theHarvester.discovery import whoisfreaks
from theHarvester.discovery.constants import MissingKey
from theHarvester.lib import core
from theHarvester.lib.core import FetcherResponse, ProxyUnavailableError, ResponseStreamError
from theHarvester.lib.source_runner import SourceRequest, run_source

if TYPE_CHECKING:
    from collections.abc import AsyncIterator


URL = 'https://api.whoisfreaks.com/v1.0/subdomains'


class ProviderSession:
    def __init__(self) -> None:
        self.exited = False
        self.proxy: bool | None = None


@pytest.fixture(autouse=True)
def provider_session(monkeypatch: pytest.MonkeyPatch) -> ProviderSession:
    session = ProviderSession()

    @contextlib.asynccontextmanager
    async def fake_open_session(*, proxy: bool) -> AsyncIterator[ProviderSession]:
        session.proxy = proxy
        try:
            yield session
        finally:
            session.exited = True

    monkeypatch.setattr(whoisfreaks.AsyncFetcher, 'open_session', fake_open_session)
    monkeypatch.setattr(whoisfreaks.Core, 'whoisfreaks_key', staticmethod(lambda: ' test-key '))
    return session


def _page(page: object, total_pages: object, *names: object, **extra: Any) -> FetcherResponse:
    rows = [{'subdomain': name, 'first_seen': '2024-01-01', 'last_seen': '2026-01-01'} for name in names]
    body = {
        'domain': 'example.com',
        'status': True,
        'query_time': '2026-01-01T00:00:00',
        'current_page': page,
        'total_pages': total_pages,
        'total_records': len(rows),
        'subdomains': rows,
        **extra,
    }
    return FetcherResponse(body, 200, {})


def _install(monkeypatch: pytest.MonkeyPatch, responses: list[FetcherResponse | ResponseStreamError]) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    async def fake_fetch(url: str, **kwargs: Any) -> FetcherResponse:
        calls.append({'url': url, **kwargs})
        response = responses.pop(0)
        if isinstance(response, ResponseStreamError):
            raise response
        return response

    monkeypatch.setattr(whoisfreaks.AsyncFetcher, 'fetch_json', fake_fetch)
    return calls


@pytest.mark.provider_contract('whoisfreaks')
@pytest.mark.asyncio
async def test_pages_are_followed_and_scoped_hostnames_are_returned(
    monkeypatch: pytest.MonkeyPatch,
    provider_session: ProviderSession,
) -> None:
    calls = _install(
        monkeypatch,
        [
            _page(1, 2, 'API.Example.COM.', 'outside.test', secret='provider-secret-payload'),
            _page(2, 2, 'www.example.com'),
        ],
    )
    search = whoisfreaks.SearchWhoisFreaks('example.com', 200)
    report = await search.process(proxy=True)

    assert await search.get_hostnames() == {'api.example.com', 'www.example.com'}
    assert report is None
    assert [call['url'] for call in calls] == [URL, URL]
    assert all(call['session'] is provider_session for call in calls)
    assert [call['params'] for call in calls] == [
        {'apiKey': 'test-key', 'domain': 'example.com', 'page': '1'},
        {'apiKey': 'test-key', 'domain': 'example.com', 'page': '2'},
    ]
    assert provider_session.proxy is True
    assert provider_session.exited is True


@pytest.fixture
def small_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    # The provider serves up to 100 records per page; two keeps the fixtures short.
    monkeypatch.setattr(whoisfreaks.SearchWhoisFreaks, 'PAGE_SIZE', 2)


async def _run(limit: int | None) -> Any:
    return (await run_source(SourceRequest('whoisfreaks', 'example.com', limit, 0, False, True))).execution


@pytest.mark.usefixtures('small_pages')
@pytest.mark.asyncio
async def test_limit_truncating_a_page_reports_result_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _install(
        monkeypatch,
        [
            _page(1, 3, 'a.example.com', 'b.example.com'),
            _page(2, 3, 'c.example.com', 'd.example.com'),
        ],
    )
    search = whoisfreaks.SearchWhoisFreaks('example.com', 3)
    report = await search.process()

    assert await search.get_hostnames() == {'a.example.com', 'b.example.com', 'c.example.com'}
    assert report is not None
    assert (report.status, report.stop_reason) == ('completed', 'result-limit')
    assert len(calls) == 2


@pytest.mark.usefixtures('small_pages')
@pytest.mark.asyncio
async def test_runner_records_result_limit_when_the_limit_truncates_a_page(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(
        monkeypatch,
        [
            _page(1, 3, 'a.example.com', 'b.example.com'),
            _page(2, 3, 'c.example.com', 'd.example.com'),
        ],
    )
    execution = await _run(3)

    assert (execution.status, execution.stop_reason, execution.result_count) == ('completed', 'result-limit', 3)


@pytest.mark.usefixtures('small_pages')
@pytest.mark.asyncio
async def test_runner_records_result_limit_when_every_examined_row_is_out_of_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install(monkeypatch, [_page(1, 2, 'one.outside.test', 'two.outside.test', 'three.outside.test')])
    execution = await _run(2)

    assert (execution.status, execution.stop_reason, execution.result_count) == ('completed', 'result-limit', 0)


@pytest.mark.usefixtures('small_pages')
@pytest.mark.asyncio
async def test_limit_reached_on_a_page_boundary_stops_before_unread_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _install(monkeypatch, [_page(1, 3, 'a.example.com', 'b.example.com')])
    report = await whoisfreaks.SearchWhoisFreaks('example.com', 2).process()

    assert report is not None
    assert (report.status, report.stop_reason) == ('completed', 'result-limit')
    assert len(calls) == 1


@pytest.mark.usefixtures('small_pages')
@pytest.mark.asyncio
async def test_limit_met_exactly_at_the_last_page_is_a_normal_completion(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(monkeypatch, [_page(1, 2, 'a.example.com', 'b.example.com'), _page(2, 2, 'c.example.com')])
    execution = await _run(3)

    assert (execution.status, execution.stop_reason, execution.result_count) == ('completed', None, 3)


@pytest.mark.usefixtures('small_pages')
@pytest.mark.asyncio
async def test_short_pages_cannot_exceed_the_request_ceiling(monkeypatch: pytest.MonkeyPatch) -> None:
    # A limit of four needs two full pages; short pages leave it unmet, and no third page is billed.
    calls = _install(
        monkeypatch,
        [_page(1, 5, 'a.example.com'), _page(2, 5, 'b.example.com'), _page(3, 5, 'c.example.com')],
    )
    search = whoisfreaks.SearchWhoisFreaks('example.com', 4)
    report = await search.process()

    assert await search.get_hostnames() == {'a.example.com', 'b.example.com'}
    assert report is not None
    assert (report.status, report.stop_reason) == ('partial', 'request-limit')
    assert [call['params']['page'] for call in calls] == ['1', '2']


@pytest.mark.usefixtures('small_pages')
@pytest.mark.asyncio
async def test_runner_reports_partial_coverage_at_the_request_ceiling(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(monkeypatch, [_page(1, 5, 'a.example.com'), _page(2, 5, 'b.example.com')])
    execution = await _run(4)

    assert (execution.status, execution.stop_reason, execution.result_count) == ('partial', 'request-limit', 2)


@pytest.mark.usefixtures('small_pages')
@pytest.mark.asyncio
async def test_limit_stop_keeps_an_earlier_malformed_row_report(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(monkeypatch, [_page(1, 3, 'a.example.com', 7, 'b.example.com')])
    search = whoisfreaks.SearchWhoisFreaks('example.com', 2)
    report = await search.process()

    assert await search.get_hostnames() == {'a.example.com'}
    assert report is not None
    assert (report.status, report.stop_reason) == ('failed', 'invalid-response')


@pytest.mark.asyncio
async def test_no_limit_follows_every_reported_page(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _install(
        monkeypatch,
        [_page(1, 3, 'a.example.com'), _page(2, 3, 'b.example.com'), _page(3, 3, 'c.example.com')],
    )
    search = whoisfreaks.SearchWhoisFreaks('example.com', None)
    report = await search.process()

    assert await search.get_hostnames() == {'a.example.com', 'b.example.com', 'c.example.com'}
    assert report is None
    assert [call['params']['page'] for call in calls] == ['1', '2', '3']


@pytest.mark.asyncio
async def test_zero_records_is_a_normal_end(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _install(monkeypatch, [_page(1, 0)])
    search = whoisfreaks.SearchWhoisFreaks('example.com', None)
    report = await search.process()

    assert await search.get_hostnames() == set()
    assert report is None
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_empty_page_stops_pagination(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _install(monkeypatch, [_page(1, 50, 'a.example.com'), _page(2, 50)])
    search = whoisfreaks.SearchWhoisFreaks('example.com', None)
    report = await search.process()

    assert await search.get_hostnames() == {'a.example.com'}
    assert report is None
    assert len(calls) == 2


@pytest.mark.parametrize('key', [None, '', '  '])
def test_missing_or_blank_key_fails_closed(monkeypatch: pytest.MonkeyPatch, key: str | None) -> None:
    monkeypatch.setattr(whoisfreaks.Core, 'whoisfreaks_key', staticmethod(lambda: key))
    with pytest.raises(MissingKey):
        whoisfreaks.SearchWhoisFreaks('example.com', 10)


@pytest.mark.parametrize('limit', [0, -1, True, 1.5])
def test_limit_must_be_positive(limit: Any) -> None:
    with pytest.raises(ValueError, match='positive integer'):
        whoisfreaks.SearchWhoisFreaks('example.com', limit)


@pytest.mark.parametrize(
    ('response', 'status', 'reason'),
    [
        (ResponseStreamError('transport-error'), 'failed', 'transport-error'),
        (ResponseStreamError('response-limit'), 'partial', 'response-limit'),
        (FetcherResponse({'status': 401, 'error': 'Api Access Exception'}, 401, {}), 'failed', 'access-denied'),
        (FetcherResponse({'status': 429, 'error': 'Too Many Requests'}, 429, {}), 'rate-limited', 'http-429'),
        (FetcherResponse({}, 503, {}), 'failed', 'http-503'),
        (FetcherResponse([], 200, {}), 'failed', 'invalid-response'),
        (FetcherResponse({'status': False, 'subdomains': [], 'total_pages': 0}, 200, {}), 'failed', 'invalid-response'),
        (_page(1, 1, subdomains='many'), 'failed', 'invalid-response'),
        (_page(1, '1'), 'failed', 'invalid-response'),
        (_page(1, True), 'failed', 'invalid-response'),
        (_page(1, -1), 'failed', 'invalid-response'),
        (FetcherResponse({'status': True, 'subdomains': [], 'total_pages': 0}, 200, {}), 'failed', 'invalid-response'),
        (_page(True, 0), 'failed', 'invalid-response'),
        (_page('1', 0), 'failed', 'invalid-response'),
        (_page(1.0, 0), 'failed', 'invalid-response'),
        (_page(2, 0), 'failed', 'invalid-response'),
    ],
)
@pytest.mark.asyncio
async def test_provider_failures_are_truthful(
    monkeypatch: pytest.MonkeyPatch,
    response: FetcherResponse | ResponseStreamError,
    status: str,
    reason: str,
) -> None:
    _install(monkeypatch, [response])
    report = await whoisfreaks.SearchWhoisFreaks('example.com', 10).process()

    assert report is not None
    assert report.status == status
    assert report.stop_reason == reason


@pytest.mark.parametrize('bad_name', [7, 'not a hostname.example.com'])
@pytest.mark.asyncio
async def test_malformed_rows_preserve_valid_results(monkeypatch: pytest.MonkeyPatch, bad_name: object) -> None:
    _install(monkeypatch, [_page(1, 1, 'ok.example.com', bad_name)])
    search = whoisfreaks.SearchWhoisFreaks('example.com', 10)
    report = await search.process()

    assert await search.get_hostnames() == {'ok.example.com'}
    assert report is not None
    assert report.status == 'failed'
    assert report.stop_reason == 'invalid-response'


@pytest.mark.asyncio
async def test_later_page_rate_limit_preserves_earlier_results(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(monkeypatch, [_page(1, 2, 'api.example.com'), FetcherResponse({}, 429, {})])
    search = whoisfreaks.SearchWhoisFreaks('example.com', None)
    report = await search.process()

    assert await search.get_hostnames() == {'api.example.com'}
    assert report is not None
    assert (report.status, report.stop_reason) == ('rate-limited', 'http-429')


@pytest.mark.asyncio
async def test_runner_saves_a_later_rate_limit_with_results_as_partial(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(monkeypatch, [_page(1, 2, 'api.example.com'), FetcherResponse({}, 429, {})])
    execution = await _run(None)

    assert (execution.status, execution.stop_reason, execution.result_count) == ('partial', 'http-429', 1)


@pytest.mark.asyncio
async def test_runner_saves_a_first_page_rate_limit_as_rate_limited(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(monkeypatch, [FetcherResponse({}, 429, {})])
    execution = await _run(None)

    assert (execution.status, execution.stop_reason, execution.result_count) == ('rate-limited', 'http-429', 0)


class PagedProvider:
    """Serves each page only after the page before it, as a stateful provider would."""

    def __init__(self, pages: dict[int, list[str]], *, total_pages: int, echoed: dict[int, int] | None = None) -> None:
        self.pages = pages
        self.total_pages = total_pages
        self.echoed = echoed or {}
        self.served: list[int] = []

    async def fetch(self, _url: str, **kwargs: Any) -> FetcherResponse:
        page = int(kwargs['params']['page'])
        assert page == len(self.served) + 1, 'page requested out of order'
        self.served.append(page)
        return _page(self.echoed.get(page, page), self.total_pages, *self.pages.get(page, []))


@pytest.mark.asyncio
async def test_each_page_follows_the_page_before_it(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = PagedProvider({1: ['a.example.com'], 2: ['b.example.com'], 3: ['c.example.com']}, total_pages=3)
    monkeypatch.setattr(whoisfreaks.AsyncFetcher, 'fetch_json', provider.fetch)
    search = whoisfreaks.SearchWhoisFreaks('example.com', None)
    report = await search.process()

    assert report is None
    assert provider.served == [1, 2, 3]
    assert await search.get_hostnames() == {'a.example.com', 'b.example.com', 'c.example.com'}


@pytest.mark.asyncio
async def test_mismatched_current_page_is_not_read_as_exhaustion(monkeypatch: pytest.MonkeyPatch) -> None:
    # Page two claims to be page one of two again; total_pages alone would look like the end.
    provider = PagedProvider({1: ['a.example.com'], 2: []}, total_pages=2, echoed={2: 1})
    monkeypatch.setattr(whoisfreaks.AsyncFetcher, 'fetch_json', provider.fetch)
    execution = await _run(None)

    assert provider.served == [1, 2]
    assert (execution.status, execution.stop_reason, execution.result_count) == ('partial', 'invalid-response', 1)


@pytest.mark.asyncio
async def test_unexpected_error_is_reported_without_details(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def fake_fetch(_url: str, **_kwargs: Any) -> FetcherResponse:
        raise RuntimeError('provider-secret-payload')

    monkeypatch.setattr(whoisfreaks.AsyncFetcher, 'fetch_json', fake_fetch)
    with caplog.at_level('INFO'):
        report = await whoisfreaks.SearchWhoisFreaks('example.com', 10).process()

    assert report is not None
    assert report.status == 'failed'
    assert report.stop_reason == 'transport-error'
    assert 'RuntimeError' in caplog.text
    assert 'provider-secret-payload' not in caplog.text


@pytest.mark.asyncio
async def test_cancellation_closes_provider_session(
    monkeypatch: pytest.MonkeyPatch,
    provider_session: ProviderSession,
) -> None:
    async def fake_fetch(_url: str, **_kwargs: Any) -> FetcherResponse:
        raise asyncio.CancelledError('operator-stop')

    monkeypatch.setattr(whoisfreaks.AsyncFetcher, 'fetch_json', fake_fetch)

    with pytest.raises(asyncio.CancelledError, match='operator-stop'):
        await whoisfreaks.SearchWhoisFreaks('example.com', 10).process()
    assert provider_session.exited is True


@pytest.mark.parametrize(
    ('page_status', 'page_body', 'reason'),
    [
        pytest.param(302, '', 'http-302', id='redirect'),
        pytest.param(429, 'x' * 513, 'http-429', id='oversized-rate-limit'),
        pytest.param(200, 'x' * 513, 'response-limit', id='oversized-success'),
        pytest.param(200, 'not-json', 'invalid-response', id='invalid-json'),
    ],
)
@pytest.mark.asyncio
async def test_later_page_transport_failure_retains_earlier_results(
    monkeypatch: pytest.MonkeyPatch,
    unused_tcp_port: int,
    page_status: int,
    page_body: str,
    reason: str,
) -> None:
    pages: list[str] = []
    redirect_hits: list[str] = []
    sessions: list[ClientSession] = []

    async def provider(request: web.Request) -> web.Response:
        assert request.query['apiKey'] == 'test-key'
        page = request.query['page']
        pages.append(page)
        if page == '1':
            return web.json_response(_page(1, 2, 'api.example.com').body)
        headers = {'Location': '/redirect'} if page_status == 302 else None
        return web.Response(status=page_status, text=page_body, headers=headers)

    async def redirect(request: web.Request) -> web.Response:
        redirect_hits.append(request.path)
        return web.json_response(_page(2, 2, 'redirect.example.com').body)

    @contextlib.asynccontextmanager
    async def open_loopback_session(*, proxy: bool) -> AsyncIterator[ClientSession]:
        assert proxy is False
        async with ClientSession() as session:
            sessions.append(session)
            yield session

    app = web.Application()
    app.router.add_get('/provider', provider)
    app.router.add_get('/redirect', redirect)
    runner = web.AppRunner(app)
    await runner.setup()
    try:
        await web.TCPSite(runner, '127.0.0.1', unused_tcp_port).start()
        monkeypatch.setattr(whoisfreaks.SearchWhoisFreaks, 'URL', f'http://127.0.0.1:{unused_tcp_port}/provider')
        monkeypatch.setattr(whoisfreaks.AsyncFetcher, 'open_session', open_loopback_session)
        monkeypatch.setattr(core, 'MAX_PROVIDER_JSON_BYTES', 512)
        execution = await _run(None)
    finally:
        await runner.cleanup()

    assert pages == ['1', '2']
    assert redirect_hits == []
    assert len(sessions) == 1
    assert sessions[0].closed
    assert (execution.status, execution.stop_reason, execution.result_count) == ('partial', reason, 1)


@pytest.mark.asyncio
async def test_proxy_unavailable_is_reported_in_adapter_and_runner(monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable_session(*, proxy: bool) -> None:
        assert proxy is True
        raise ProxyUnavailableError('proxy-unavailable')

    monkeypatch.setattr(whoisfreaks.AsyncFetcher, 'open_session', unavailable_session)
    search = whoisfreaks.SearchWhoisFreaks('example.com', 10)
    report = await search.process(proxy=True)
    assert report is not None
    assert (report.status, report.stop_reason) == ('failed', 'proxy-unavailable')

    monkeypatch.setattr(whoisfreaks.AsyncFetcher, '_proxy_list', {'http': [], 'socks5': []})
    outcome = await run_source(SourceRequest('whoisfreaks', 'example.com', 10, 0, True, True))
    assert (outcome.execution.status, outcome.execution.stop_reason) == ('failed', 'proxy-unavailable')
    assert outcome.observations == ()
