from __future__ import annotations

import asyncio
import contextlib
from typing import TYPE_CHECKING, Any

import pytest

from theHarvester.discovery import whoisfreaks
from theHarvester.discovery.constants import MissingKey
from theHarvester.lib.core import FetcherResponse

if TYPE_CHECKING:
    from collections.abc import AsyncIterator


URL = 'https://api.whoisfreaks.com/v1.0/subdomains'


class ProviderSession:
    def __init__(self) -> None:
        self.exited = False


@pytest.fixture(autouse=True)
def provider_session(monkeypatch: pytest.MonkeyPatch) -> ProviderSession:
    session = ProviderSession()

    @contextlib.asynccontextmanager
    async def fake_open_session(**_kwargs: Any) -> AsyncIterator[object]:
        try:
            yield session
        finally:
            session.exited = True

    monkeypatch.setattr(whoisfreaks.AsyncFetcher, 'open_session', fake_open_session)
    monkeypatch.setattr(whoisfreaks.Core, 'whoisfreaks_key', staticmethod(lambda: 'test-key'))
    return session


def _page(page: int, total_pages: int, *names: object, **extra: Any) -> FetcherResponse:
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


def _install(monkeypatch: pytest.MonkeyPatch, responses: list[FetcherResponse | None]) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    async def fake_fetch(**kwargs: Any) -> FetcherResponse | None:
        calls.append(kwargs)
        return responses.pop(0)

    monkeypatch.setattr(whoisfreaks.AsyncFetcher, 'fetch', fake_fetch)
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
    search = whoisfreaks.SearchWhoisFreaks('example.com', 10)
    report = await search.process(proxy=True)

    assert await search.get_hostnames() == {'api.example.com', 'www.example.com'}
    assert report is None
    assert [call['url'] for call in calls] == [URL, URL]
    assert all(call['session'] is provider_session for call in calls)
    assert [call['params'] for call in calls] == [
        {'apiKey': 'test-key', 'domain': 'example.com', 'page': '1'},
        {'apiKey': 'test-key', 'domain': 'example.com', 'page': '2'},
    ]
    assert all(call['json'] is True and call['include_metadata'] is True for call in calls)
    assert provider_session.exited is True


@pytest.mark.asyncio
async def test_limit_bounds_records_and_page_requests(monkeypatch: pytest.MonkeyPatch) -> None:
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
    assert report is None
    assert len(calls) == 2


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
        (None, 'failed', 'transport-error'),
        (FetcherResponse({'status': 401, 'error': 'Api Access Exception'}, 401, {}), 'failed', 'access-denied'),
        (FetcherResponse({'status': 429, 'error': 'Too Many Requests'}, 429, {}), 'rate-limited', 'http-429'),
        (FetcherResponse({}, 503, {}), 'failed', 'http-503'),
        (FetcherResponse([], 200, {}), 'failed', 'invalid-response'),
        (FetcherResponse({'status': False, 'subdomains': [], 'total_pages': 0}, 200, {}), 'failed', 'invalid-response'),
        (FetcherResponse({'status': True, 'subdomains': 'many', 'total_pages': 1}, 200, {}), 'failed', 'invalid-response'),
        (FetcherResponse({'status': True, 'subdomains': [], 'total_pages': '1'}, 200, {}), 'failed', 'invalid-response'),
        (FetcherResponse({'status': True, 'subdomains': [], 'total_pages': True}, 200, {}), 'failed', 'invalid-response'),
    ],
)
@pytest.mark.asyncio
async def test_provider_failures_are_truthful(
    monkeypatch: pytest.MonkeyPatch,
    response: FetcherResponse | None,
    status: str,
    reason: str,
) -> None:
    _install(monkeypatch, [response])
    report = await whoisfreaks.SearchWhoisFreaks('example.com', 10).process()

    assert report is not None
    assert report.status == status
    assert report.stop_reason == reason


@pytest.mark.asyncio
async def test_malformed_rows_preserve_valid_results(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(monkeypatch, [_page(1, 1, 'ok.example.com', 7)])
    search = whoisfreaks.SearchWhoisFreaks('example.com', 10)
    report = await search.process()

    assert await search.get_hostnames() == {'ok.example.com'}
    assert report is not None
    assert report.status == 'failed'
    assert report.stop_reason == 'invalid-response'


@pytest.mark.asyncio
async def test_later_page_rate_limit_preserves_earlier_results(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(monkeypatch, [_page(1, 2, 'api.example.com'), FetcherResponse({}, 429, {})])
    search = whoisfreaks.SearchWhoisFreaks('example.com', 10)
    report = await search.process()

    assert await search.get_hostnames() == {'api.example.com'}
    assert report is not None
    assert report.status == 'rate-limited'
    assert report.stop_reason == 'http-429'


@pytest.mark.asyncio
async def test_unexpected_error_is_reported_without_details(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_fetch(**_kwargs: Any) -> FetcherResponse:
        raise RuntimeError('provider-secret-payload')

    monkeypatch.setattr(whoisfreaks.AsyncFetcher, 'fetch', fake_fetch)
    report = await whoisfreaks.SearchWhoisFreaks('example.com', 10).process()

    assert report is not None
    assert report.status == 'failed'
    assert report.stop_reason == 'transport-error'


@pytest.mark.asyncio
async def test_cancellation_closes_provider_session(
    monkeypatch: pytest.MonkeyPatch,
    provider_session: ProviderSession,
) -> None:
    async def fake_fetch(**_kwargs: Any) -> FetcherResponse:
        raise asyncio.CancelledError('operator-stop')

    monkeypatch.setattr(whoisfreaks.AsyncFetcher, 'fetch', fake_fetch)

    with pytest.raises(asyncio.CancelledError, match='operator-stop'):
        await whoisfreaks.SearchWhoisFreaks('example.com', 10).process()
    assert provider_session.exited is True
