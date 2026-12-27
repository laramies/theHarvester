from __future__ import annotations

import asyncio
import contextlib
import json
import sqlite3
import sys
from typing import TYPE_CHECKING, Any

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from theHarvester import __main__ as theharvester_main
from theHarvester.discovery import vantaprism
from theHarvester.lib.core import ProxyUnavailableError
from theHarvester.lib.database import ResultStore
from theHarvester.lib.source_catalog import resolve_sources
from theHarvester.lib.source_execution import SourceExecutionReport
from theHarvester.lib.source_runner import SourceRequest, run_source

if TYPE_CHECKING:
    from collections.abc import AsyncIterator
    from pathlib import Path

    from aiohttp import ClientSession

pytestmark = pytest.mark.provider_contract('vantaprism')

INVALID = SourceExecutionReport('failed', 'invalid-response')


def entry(url: object) -> dict[str, object]:
    return {'url': url, 'machines': 1}


def domain_body(*subdomains: object) -> dict[str, Any]:
    return {'data': {'domain': 'example.com', 'subdomains': list(subdomains)}}


def urls_body(employee: object = (), user: object = ()) -> dict[str, Any]:
    def entries(urls: object) -> object:
        return [entry(url) for url in urls] if isinstance(urls, (list, tuple)) else urls

    return {'data': {'domain': 'example.com', 'employee_urls': entries(employee), 'user_urls': entries(user)}}


class LoopbackAPI:
    """Serve both endpoints and record each request."""

    def __init__(self) -> None:
        self.domain: Any = domain_body('www.example.com')
        self.urls: Any = urls_body()
        self.domain_status = 200
        self.urls_status = 200
        self.hold_urls = False
        self.holding = asyncio.Event()
        self.requests: list[tuple[str, str | None]] = []

    async def handle_domain(self, request: web.Request) -> web.Response:
        self.requests.append(('domain', request.query.get('value')))
        return web.json_response(self.domain, status=self.domain_status)

    async def handle_urls(self, request: web.Request) -> web.Response:
        self.requests.append(('domain/urls', request.query.get('value')))
        if self.hold_urls:
            self.holding.set()
            await asyncio.Event().wait()
        return web.json_response(self.urls, status=self.urls_status)


@pytest.fixture
async def api(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[LoopbackAPI]:
    provider = LoopbackAPI()
    app = web.Application()
    app.router.add_get('/domain', provider.handle_domain)
    app.router.add_get('/domain/urls', provider.handle_urls)
    async with TestServer(app) as server:
        monkeypatch.setattr(vantaprism.SearchVantaPrism, 'API_URL', str(server.make_url('')).rstrip('/'))
        yield provider


@pytest.fixture
def sessions(monkeypatch: pytest.MonkeyPatch) -> list[ClientSession]:
    """Record each client session the shared transport builds."""
    built: list[ClientSession] = []
    build_session = vantaprism.AsyncFetcher._build_session

    async def tracked(*args: Any, **kwargs: Any) -> ClientSession:
        session = await build_session(*args, **kwargs)
        built.append(session)
        return session

    monkeypatch.setattr(vantaprism.AsyncFetcher, '_build_session', tracked)
    return built


async def test_collects_scoped_hostnames_and_urls_over_one_session(api: LoopbackAPI, sessions: list[ClientSession]) -> None:
    api.domain = domain_body('WWW.Example.COM.', 'www.example.com', 'vpn.example.com', 'notexample.com', 'example.com.other.test')
    api.urls = urls_body(
        employee=['https://vpn.example.com/login', 'https://example.com.other.test/login'],
        user=['https://www.example.com/signin', 'https://vpn.example.com/login', 'android-app-without-a-host'],
    )
    search = vantaprism.SearchVantaPrism('Example.com')

    assert await search.process() is None
    assert await search.get_hostnames() == {'www.example.com', 'vpn.example.com'}
    assert await search.get_urls() == {'https://vpn.example.com/login', 'https://www.example.com/signin'}
    assert api.requests == [('domain', 'example.com'), ('domain/urls', 'example.com')]
    assert len(sessions) == 1
    assert sessions[0].closed is True


@pytest.mark.parametrize(
    ('url', 'saved'),
    [
        ('https://www.example.com/reset?code=synthetic', {'https://www.example.com/reset'}),
        ('https://www.example.com/app#session=synthetic', {'https://www.example.com/app'}),
        ('https://user:synthetic@www.example.com/login', {'https://www.example.com/login'}),
        ('HTTPS://WWW.Example.com:8443/Login', {'https://www.example.com:8443/Login'}),
        ('android://synthetic@www.example.com/', set()),
    ],
)
async def test_urls_are_reduced_before_they_are_kept(api: LoopbackAPI, url: str, saved: set[str]) -> None:
    api.urls = urls_body(employee=[url], user=[url])
    search = vantaprism.SearchVantaPrism('example.com')

    assert await search.process() is None
    assert await search.get_urls() == saved


async def test_reports_and_database_hold_only_hostnames_and_reduced_urls(
    api: LoopbackAPI, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Run the CLI on synthetic answers. Everything that must not be saved contains ``discard``."""
    api.domain['data'] |= {
        'totals': {'machines': 3, 'discard-total': 9},
        'third_party_domains': [{'domain': 'discard.example.net', 'machines': 1}],
        'stealer_families': [{'value': 'discard-family', 'machines': 1}],
    }
    api.urls = urls_body(
        employee=['https://discard-user:discard-password@vpn.example.com/login?token=discard-token#discard-fragment'],
        user=['https://www.example.com/reset?code=discard-1', 'https://www.example.com/reset?code=discard-2'],
    )
    database = tmp_path / 'stash.sqlite'
    output = tmp_path / 'report'
    monkeypatch.setattr(theharvester_main, 'ResultStore', lambda: ResultStore(database))
    monkeypatch.setattr(sys, 'argv', ['theHarvester', '-d', 'example.com', '-b', 'vantaprism', '-f', str(output)])

    with pytest.raises(SystemExit) as exit_info:
        await theharvester_main.start()

    assert exit_info.value.code == 0
    urls = ['https://vpn.example.com/login', 'https://www.example.com/reset']
    reports = {suffix: output.with_suffix(suffix).read_text(encoding='utf-8') for suffix in ('.jsonl', '.json', '.xml')}
    findings = [json.loads(line) for line in reports['.jsonl'].splitlines()[1:]]
    assert sorted((item['type'], item['value']) for item in findings) == [
        ('hostname', 'www.example.com'),
        *(('url', url) for url in urls),
    ]
    assert json.loads(reports['.json'])['urls'] == urls
    with contextlib.closing(sqlite3.connect(database)) as connection:
        stored = '\n'.join(connection.iterdump())
    assert all(url in stored for url in urls)
    assert all('discard' not in saved for saved in (*reports.values(), stored))


def test_source_is_part_of_all() -> None:
    assert 'vantaprism' in resolve_sources('all')


async def test_answer_for_the_registrable_domain_is_narrowed_to_the_target(api: LoopbackAPI) -> None:
    api.domain = domain_body('eu.example.com', 'vpn.eu.example.com', 'www.example.com')
    api.urls = urls_body(user=['https://vpn.eu.example.com/', 'https://www.example.com/'])
    search = vantaprism.SearchVantaPrism('eu.example.com')

    assert await search.process() is None
    assert await search.get_hostnames() == {'eu.example.com', 'vpn.eu.example.com'}
    assert await search.get_urls() == {'https://vpn.eu.example.com/'}


async def test_unknown_domain_completes_after_one_request(api: LoopbackAPI) -> None:
    api.domain = {'data': None}
    search = vantaprism.SearchVantaPrism('example.com')

    assert await search.process() is None
    assert await search.get_hostnames() == set()
    assert await search.get_urls() == set()
    assert api.requests == [('domain', 'example.com')]


@pytest.mark.parametrize('field', ['employee', 'user'])
@pytest.mark.parametrize(('count', 'report'), [(19, None), (20, SourceExecutionReport('partial', 'result-cap'))])
async def test_full_url_list_is_partial_coverage(
    api: LoopbackAPI, field: str, count: int, report: SourceExecutionReport | None
) -> None:
    api.urls = urls_body(**{field: [f'https://www.example.com/{index}' for index in range(count)]})
    search = vantaprism.SearchVantaPrism('example.com')

    assert await search.process() == report
    assert len(await search.get_urls()) == count


@pytest.mark.parametrize(
    ('status', 'report'),
    [
        (403, SourceExecutionReport('failed', 'access-denied')),
        (429, SourceExecutionReport('rate-limited', 'http-429')),
        (503, SourceExecutionReport('failed', 'http-503')),
    ],
)
async def test_http_failures_are_reported_and_keep_earlier_hostnames(
    api: LoopbackAPI, status: int, report: SourceExecutionReport
) -> None:
    api.urls_status = status
    search = vantaprism.SearchVantaPrism('example.com')
    assert await search.process() == report
    assert await search.get_hostnames() == {'www.example.com'}

    api.domain_status = status
    api.requests.clear()
    search = vantaprism.SearchVantaPrism('example.com')
    assert await search.process() == report
    assert await search.get_hostnames() == set()
    assert api.requests == [('domain', 'example.com')]


@pytest.mark.parametrize('body', [[], {}, {'data': []}, {'data': {}}, {'data': {'subdomains': 'www.example.com'}}])
async def test_malformed_domain_answer_fails(api: LoopbackAPI, body: Any) -> None:
    api.domain = body

    assert await vantaprism.SearchVantaPrism('example.com').process() == INVALID


@pytest.mark.parametrize('body', [[], {'data': None}, {'data': {}}, urls_body(employee=None), urls_body(user='x')])
async def test_malformed_urls_answer_keeps_hostnames(api: LoopbackAPI, body: Any) -> None:
    api.urls = body
    search = vantaprism.SearchVantaPrism('example.com')

    assert await search.process() == INVALID
    assert await search.get_hostnames() == {'www.example.com'}


async def test_malformed_entries_are_skipped_and_reported(api: LoopbackAPI) -> None:
    api.domain = domain_body(None, 'www.example.com')
    search = vantaprism.SearchVantaPrism('example.com')
    assert await search.process() == INVALID
    assert await search.get_hostnames() == {'www.example.com'}

    api.domain = domain_body('www.example.com')
    api.urls = urls_body(employee=['https://www.example.com/', None, 'https://[broken'])
    api.urls['data']['user_urls'] = ['not-an-object']
    search = vantaprism.SearchVantaPrism('example.com')
    assert await search.process() == INVALID
    assert await search.get_urls() == {'https://www.example.com/'}


async def test_cancellation_closes_the_session_and_keeps_hostnames(api: LoopbackAPI, sessions: list[ClientSession]) -> None:
    api.hold_urls = True
    search = vantaprism.SearchVantaPrism('example.com')
    task = asyncio.create_task(search.process())
    await asyncio.wait_for(api.holding.wait(), timeout=5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert await search.get_hostnames() == {'www.example.com'}
    assert sessions[0].closed is True


@pytest.mark.parametrize(
    ('error', 'reason'),
    [(ProxyUnavailableError('no proxy'), 'proxy-unavailable'), (OSError('offline'), 'transport-error')],
)
async def test_session_failures_are_reported(monkeypatch: pytest.MonkeyPatch, error: Exception, reason: str) -> None:
    received: list[object] = []

    @contextlib.asynccontextmanager
    async def failing_session(**kwargs: Any) -> AsyncIterator[None]:
        received.append(kwargs['proxy'])
        raise error
        yield

    monkeypatch.setattr(vantaprism.AsyncFetcher, 'open_session', failing_session)

    assert await vantaprism.SearchVantaPrism('example.com').process(proxy=True) == SourceExecutionReport('failed', reason)
    assert received == [True]


async def test_runner_records_both_routes(api: LoopbackAPI) -> None:
    api.urls = urls_body(user=['https://www.example.com/signin'])

    outcome = await run_source(SourceRequest('vantaprism', 'example.com', 500, 0, False, True))

    assert outcome.execution.status == 'completed'
    assert {(item.kind, item.value) for item in outcome.observations} == {
        ('hostname', 'www.example.com'),
        ('url', 'https://www.example.com/signin'),
    }
