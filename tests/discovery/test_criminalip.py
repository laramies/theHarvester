#!/usr/bin/env python3
import asyncio
import json
import logging

import pytest

from theHarvester.discovery import criminalip
from theHarvester.lib import core as core_module
from theHarvester.lib.core import FetcherResponse
from theHarvester.lib.source_execution import SourceExecutionReport


@pytest.mark.asyncio
async def test_failed_response_body_is_not_logged(monkeypatch, caplog) -> None:
    monkeypatch.setattr(criminalip.Core, 'criminalip_key', lambda: 'test-key')
    monkeypatch.setattr(criminalip.Core, 'get_user_agent', lambda: 'test-agent')

    async def fake_post_fetch(*args, **kwargs):
        assert kwargs['include_metadata'] is True
        assert kwargs['json_body'] == {'query': 'example.com'}
        return FetcherResponse(body={'status': 500, 'secret': 'provider-secret-payload'}, status=200, headers={})

    monkeypatch.setattr(criminalip.AsyncFetcher, 'post_fetch', fake_post_fetch)
    caplog.set_level(logging.INFO, logger=criminalip.__name__)

    report = await criminalip.SearchCriminalIP('example.com').process()

    assert report == SourceExecutionReport('failed', 'provider-error')
    assert 'provider-secret-payload' not in caplog.text
    assert '500' in caplog.text


def test_idn_target_is_normalized(monkeypatch) -> None:
    monkeypatch.setattr(criminalip.Core, 'criminalip_key', lambda: 'test-key')

    search = criminalip.SearchCriminalIP('München.Example.TEST.')

    assert search.word == 'xn--mnchen-3ya.example.test'
    assert search._normalize_host('API.XN--MNCHEN-3YA.EXAMPLE.TEST.') == 'api.xn--mnchen-3ya.example.test'


@pytest.mark.asyncio
async def test_parser_handles_missing_legacy_fields(monkeypatch) -> None:
    monkeypatch.setattr(criminalip.Core, 'criminalip_key', lambda: 'test-key')

    search = criminalip.SearchCriminalIP('example.com')
    payload = {
        'data': {
            'certificates': [{'subject': 'www.example.com'}],
            'connected_domain_subdomain': [
                {'main_domain': {'domain': 'example.com'}, 'subdomains': [{'domain': 'api.example.com'}]}
            ],
            'connected_ip': [{'ip': '192.0.2.34'}],
            'connected_ip_info': [
                {
                    'asn': '15133',
                    'ip': '192.0.2.34',
                    'domain_list': [{'domain': 'mail.example.com'}],
                }
            ],
            'cookies': [{'domain': '.portal.example.com'}],
            'dns_record': {
                'dns_record_type_a': {'ipv4': [{'ip': '192.0.2.34'}], 'ipv6': []},
                'dns_record_type_ns': ['ns1.example.com.'],
            },
            'html_page_link_domains': [{'domain': 'www.iana.org', 'mapped_ips': [{'ip': '192.0.33.8'}]}],
            'links': [{'url': 'https://docs.example.com/guide'}],
            'mapped_ip': [{'ip': '203.0.113.10'}],
            'network_logs': {
                'data': [{'url': 'https://cdn.example.com/script.js', 'as_number': '64500', 'ip_port': '198.51.100.10:443'}]
            },
            'page_redirections': [[{'url': 'https://login.example.com'}]],
            'subdomains': [{'subdomain_name': 'blog.example.com'}],
        }
    }

    await search.parser(payload)

    hostnames = await search.get_hostnames()
    ips = await search.get_ips()
    asns = await search.get_asns()

    assert {
        'api.example.com',
        'blog.example.com',
        'cdn.example.com',
        'docs.example.com',
        'login.example.com',
        'www.example.com',
    }.issubset(hostnames)
    assert {'192.0.2.34', '198.51.100.10', '203.0.113.10'}.issubset(ips)
    assert {'15133', '64500'}.issubset(asns)


@pytest.mark.asyncio
async def test_do_search_uses_v2_report_endpoint(monkeypatch) -> None:
    monkeypatch.setattr(criminalip.Core, 'criminalip_key', lambda: 'test-key')
    monkeypatch.setattr(criminalip.Core, 'get_user_agent', lambda: 'test-agent')

    called_urls = []

    async def fake_post_fetch(url, **kwargs):
        assert url == 'https://api.criminalip.io/v1/domain/scan'
        return FetcherResponse(body={'status': 200, 'data': {'scan_id': 12345}}, status=200, headers={})

    async def fake_fetch(*_args, url, **_kwargs):
        called_urls.append(url)
        if '/v1/domain/status/' in url:
            return FetcherResponse(body={'status': 200, 'data': {'scan_percentage': 100}}, status=200, headers={})
        if '/v2/domain/report/' in url:
            return FetcherResponse(body={'status': 200, 'data': {}}, status=200, headers={})
        return FetcherResponse(body={'status': 500}, status=200, headers={})

    monkeypatch.setattr(criminalip.AsyncFetcher, 'post_fetch', fake_post_fetch)
    monkeypatch.setattr(criminalip.AsyncFetcher, 'fetch', fake_fetch)

    search = criminalip.SearchCriminalIP('example.com')
    await search.process()

    assert any('/v2/domain/report/12345' in url for url in called_urls)
    assert all('/v1/domain/report/' not in url for url in called_urls)


@pytest.mark.asyncio
async def test_provider_conversation_uses_one_session_and_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    responses = {
        'https://api.criminalip.io/v1/domain/scan': {'status': 200, 'data': {'scan_id': 12345}},
        'https://api.criminalip.io/v1/domain/status/12345': {'status': 200, 'data': {'scan_percentage': 100}},
        'https://api.criminalip.io/v2/domain/report/12345': {'status': 200, 'data': {}},
    }
    sessions = []
    selections = []

    class Response:
        status = 200

        def __init__(self, body) -> None:
            self.body = body
            self.headers = {}

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args) -> None:
            return None

        async def text(self) -> str:
            return json.dumps(self.body)

        async def json(self):
            return self.body

    class Session:
        def __init__(self) -> None:
            self.closed = False
            self.urls = []

        def request(self, _method: str, url: str, **_kwargs):
            self.urls.append(url)
            return Response(responses[url])

        async def close(self) -> None:
            self.closed = True

    def choose(proxies):
        selections.append(tuple(proxies))
        return proxies[len(selections) % 2]

    async def build_session(*_args, **_kwargs):
        session = Session()
        sessions.append(session)
        return session

    monkeypatch.setattr(criminalip.Core, 'criminalip_key', lambda: 'test-key')
    monkeypatch.setattr(criminalip.Core, 'get_user_agent', lambda: 'test-agent')
    monkeypatch.setattr(criminalip.AsyncFetcher, '_proxy_list', {'http': ['http://one.example', 'http://two.example']})
    monkeypatch.setattr(core_module.random, 'choice', choose)
    monkeypatch.setattr(criminalip.AsyncFetcher, '_ssl_context', staticmethod(lambda _verify=True: object()))
    monkeypatch.setattr(criminalip.AsyncFetcher, '_build_session', build_session)

    assert await criminalip.SearchCriminalIP('example.com').process(proxy=True) is None
    assert len(selections) == 1
    assert len(sessions) == 1
    assert sessions[0].urls == list(responses)
    assert sessions[0].closed is True


@pytest.mark.asyncio
async def test_waiting_scan_reports_runtime_limit(monkeypatch) -> None:
    monkeypatch.setattr(criminalip.Core, 'criminalip_key', lambda: 'test-key')
    monkeypatch.setattr(criminalip.Core, 'get_user_agent', lambda: 'test-agent')
    status_calls = 0

    async def fake_post_fetch(*_args, **_kwargs):
        return FetcherResponse(body={'status': 200, 'data': {'scan_id': 12345}}, status=200, headers={})

    async def fake_fetch(*_args, **_kwargs):
        nonlocal status_calls
        status_calls += 1
        return FetcherResponse(body={'status': 200, 'data': {'scan_percentage': 50}}, status=200, headers={})

    async def no_sleep(*_args, **_kwargs):
        return None

    monkeypatch.setattr(criminalip.AsyncFetcher, 'post_fetch', fake_post_fetch)
    monkeypatch.setattr(criminalip.AsyncFetcher, 'fetch', fake_fetch)
    monkeypatch.setattr(criminalip.asyncio, 'sleep', no_sleep)

    report = await criminalip.SearchCriminalIP('example.com').process()

    assert status_calls == 10
    assert report == SourceExecutionReport('partial', 'runtime-limit')


@pytest.mark.asyncio
async def test_polling_cancellation_propagates(monkeypatch) -> None:
    monkeypatch.setattr(criminalip.Core, 'criminalip_key', lambda: 'test-key')
    monkeypatch.setattr(criminalip.Core, 'get_user_agent', lambda: 'test-agent')

    async def fake_post_fetch(*_args, **_kwargs):
        return FetcherResponse(body={'status': 200, 'data': {'scan_id': 12345}}, status=200, headers={})

    async def fake_fetch(*_args, **_kwargs):
        return FetcherResponse(body={'status': 200, 'data': {'scan_percentage': 50}}, status=200, headers={})

    async def cancel(*_args, **_kwargs):
        raise asyncio.CancelledError

    monkeypatch.setattr(criminalip.AsyncFetcher, 'post_fetch', fake_post_fetch)
    monkeypatch.setattr(criminalip.AsyncFetcher, 'fetch', fake_fetch)
    monkeypatch.setattr(criminalip.asyncio, 'sleep', cancel)

    with pytest.raises(asyncio.CancelledError):
        await criminalip.SearchCriminalIP('example.com').process()


@pytest.mark.asyncio
async def test_provider_timeout_returns_explicit_transport_error(monkeypatch) -> None:
    monkeypatch.setattr(criminalip.Core, 'criminalip_key', lambda: 'test-key')
    monkeypatch.setattr(criminalip.Core, 'get_user_agent', lambda: 'test-agent')

    async def timeout(*_args, **_kwargs):
        raise TimeoutError

    monkeypatch.setattr(criminalip.AsyncFetcher, 'post_fetch', timeout)

    assert await criminalip.SearchCriminalIP('example.com').process() == SourceExecutionReport('failed', 'transport-error')


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ('status', 'expected_report'),
    [
        (401, SourceExecutionReport('failed', 'access-denied')),
        (403, SourceExecutionReport('failed', 'access-denied')),
        (429, SourceExecutionReport('rate-limited', 'http-429')),
        (500, SourceExecutionReport('failed', 'http-500')),
    ],
)
async def test_http_failures_are_classified_before_body_inspection(monkeypatch, status, expected_report) -> None:
    monkeypatch.setattr(criminalip.Core, 'criminalip_key', lambda: 'test-key')
    monkeypatch.setattr(criminalip.Core, 'get_user_agent', lambda: 'test-agent')

    async def fake_post_fetch(*_args, **kwargs):
        assert kwargs['include_metadata'] is True
        return FetcherResponse(body='provider detail', status=status, headers={})

    monkeypatch.setattr(criminalip.AsyncFetcher, 'post_fetch', fake_post_fetch)

    assert await criminalip.SearchCriminalIP('example.com').process() == expected_report


@pytest.mark.asyncio
async def test_transport_failure_without_a_response(monkeypatch) -> None:
    monkeypatch.setattr(criminalip.Core, 'criminalip_key', lambda: 'test-key')
    monkeypatch.setattr(criminalip.Core, 'get_user_agent', lambda: 'test-agent')

    async def fake_post_fetch(*_args, **_kwargs):
        return None

    monkeypatch.setattr(criminalip.AsyncFetcher, 'post_fetch', fake_post_fetch)

    assert await criminalip.SearchCriminalIP('example.com').process() == SourceExecutionReport('failed', 'transport-error')


@pytest.mark.asyncio
async def test_parser_keeps_only_addresses_and_asns_tied_to_the_target(monkeypatch) -> None:
    monkeypatch.setattr(criminalip.Core, 'criminalip_key', lambda: 'test-key')
    search = criminalip.SearchCriminalIP('example.com')
    payload = {
        'data': {
            'connected_ip': [{'ip': '198.51.100.99'}],
            'connected_ip_info': [
                {'asn': '64496', 'ip': '192.0.2.34', 'domain_list': [{'domain': 'mail.example.com'}]},
                {'asn': '64497', 'ip': '198.51.100.50', 'domain_list': [{'domain': 'cdn.example.net'}]},
            ],
            'dns_record': {
                'dns_record_type_a': {'ipv4': [{'ip': '192.0.2.10'}], 'ipv6': ['2001:db8::10']},
                'dns_record_type_txt': ['', '   ', 'v=spf1 -all'],
                'dns_record_type_ns': ['ns1.example.com.'],
            },
            'domain_list': [
                {'asn': '64498', 'ip': '192.0.2.40', 'domain_list': [{'domain': 'shop.example.com'}]},
                {'asn': '64499', 'ip': '198.51.100.60', 'domain_list': [{'domain': 'tracker.example.org'}]},
            ],
            'mapped_ip': [{'ip': '203.0.113.10'}],
            'network_logs': {
                'data': [
                    {'url': 'https://static.example.com/app.js', 'as_number': '64500', 'ip_port': '192.0.2.50:443'},
                    {'url': 'https://[2001:db8::1]/', 'as_number': '64501', 'ip_port': '[2001:db8::1]:443'},
                    {'url': 'https://analytics.example.net/t.js', 'as_number': '64502', 'ip_port': '198.51.100.70:443'},
                    {'url': 'https://edge.example.com/', 'as_number': '64503', 'ip_port': '[2001:db8::50]:443'},
                ]
            },
        }
    }

    await search.parser(payload)

    assert await search.get_hostnames() == {
        'edge.example.com',
        'mail.example.com',
        'ns1.example.com',
        'shop.example.com',
        'static.example.com',
    }
    assert await search.get_ips() == {
        '192.0.2.10',
        '192.0.2.34',
        '192.0.2.40',
        '192.0.2.50',
        '2001:db8::10',
        '2001:db8::50',
        '203.0.113.10',
    }
    assert await search.get_asns() == {'64496', '64498', '64500', '64503'}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ('scan_body', 'status_body'),
    [
        ({'status': 200, 'data': None}, None),
        ({'status': 200, 'data': {'scan_id': 12345}}, {'status': 200, 'data': None}),
    ],
)
async def test_null_data_is_an_invalid_response(monkeypatch, scan_body, status_body) -> None:
    monkeypatch.setattr(criminalip.Core, 'criminalip_key', lambda: 'test-key')
    monkeypatch.setattr(criminalip.Core, 'get_user_agent', lambda: 'test-agent')

    async def fake_post_fetch(*_args, **_kwargs):
        return FetcherResponse(body=scan_body, status=200, headers={})

    async def fake_fetch(*_args, **_kwargs):
        return FetcherResponse(body=status_body, status=200, headers={})

    monkeypatch.setattr(criminalip.AsyncFetcher, 'post_fetch', fake_post_fetch)
    monkeypatch.setattr(criminalip.AsyncFetcher, 'fetch', fake_fetch)

    report = await criminalip.SearchCriminalIP('example.com').process()

    assert report == SourceExecutionReport('failed', 'invalid-response')


@pytest.mark.asyncio
async def test_empty_dns_text_record_does_not_abort_the_report(monkeypatch) -> None:
    monkeypatch.setattr(criminalip.Core, 'criminalip_key', lambda: 'test-key')
    monkeypatch.setattr(criminalip.Core, 'get_user_agent', lambda: 'test-agent')
    report_body = {
        'status': 200,
        'data': {
            'dns_record': {'dns_record_type_txt': [''], 'dns_record_type_cname': ['www.example.com.']},
            'subdomains': [{'subdomain_name': 'api.example.com'}],
        },
    }

    async def fake_post_fetch(*_args, **_kwargs):
        return FetcherResponse(body={'status': 200, 'data': {'scan_id': 12345}}, status=200, headers={})

    async def fake_fetch(*_args, url, **_kwargs):
        if '/v1/domain/status/' in url:
            return FetcherResponse(body={'status': 200, 'data': {'scan_percentage': 100}}, status=200, headers={})
        return FetcherResponse(body=report_body, status=200, headers={})

    monkeypatch.setattr(criminalip.AsyncFetcher, 'post_fetch', fake_post_fetch)
    monkeypatch.setattr(criminalip.AsyncFetcher, 'fetch', fake_fetch)
    search = criminalip.SearchCriminalIP('example.com')

    assert await search.process() is None
    assert await search.get_hostnames() == {'api.example.com', 'www.example.com'}


pytestmark = pytest.mark.provider_contract('criminalip')
