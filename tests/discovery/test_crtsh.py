import asyncio

import pytest

from theHarvester.discovery import crtsh
from theHarvester.lib.core import FetcherResponse
from theHarvester.lib.source_runner import SourceRequest, run_source


def _patch_fetch(monkeypatch, payload):
    import theHarvester.lib.core as core_module

    calls = []

    async def fake_fetch_all(urls, headers=None, proxy=False, json=False, include_metadata=False):
        calls.append(urls)
        assert include_metadata is True
        return [FetcherResponse(body=payload, status=200, headers={})]

    monkeypatch.setattr(core_module.AsyncFetcher, 'fetch_all', staticmethod(fake_fetch_all), raising=True)
    return calls


def _patch_sleep(monkeypatch):
    delays = []

    async def fake_sleep(delay):
        delays.append(delay)

    monkeypatch.setattr(asyncio, 'sleep', fake_sleep)
    return delays


class TestCrtshSearch:
    def test_init_sets_state(self):
        search = crtsh.SearchCrtsh('example.com')
        assert search.word == 'example.com'
        assert search.data == []
        assert search.proxy is False

    @pytest.mark.asyncio
    async def test_process_collects_hostnames(self, monkeypatch):
        _patch_fetch(monkeypatch, [{'name_value': 'www.example.com'}, {'name_value': 'mail.example.com'}])
        search = crtsh.SearchCrtsh('example.com')
        report = await search.process(proxy=True)
        assert report is None
        assert search.proxy is True
        assert set(await search.get_hostnames()) == {'www.example.com', 'mail.example.com'}

    @pytest.mark.asyncio
    async def test_wildcard_prefix_is_stripped(self, monkeypatch):
        _patch_fetch(monkeypatch, [{'name_value': '*.example.com'}])
        search = crtsh.SearchCrtsh('example.com')
        report = await search.process()
        assert report is None
        assert set(await search.get_hostnames()) == {'example.com'}

    @pytest.mark.asyncio
    async def test_multiline_name_value_is_split(self, monkeypatch):
        _patch_fetch(monkeypatch, [{'name_value': 'a.example.com\nb.example.com'}])
        search = crtsh.SearchCrtsh('example.com')
        report = await search.process()
        assert report is None
        assert set(await search.get_hostnames()) == {'a.example.com', 'b.example.com'}

    @pytest.mark.asyncio
    async def test_multiline_name_value_strips_wildcard_on_every_line(self, monkeypatch):
        _patch_fetch(
            monkeypatch,
            [{'name_value': 'a.example.com\n*.b.example.com'}, {'name_value': '*.c.example.com\n*.d.example.com'}],
        )
        search = crtsh.SearchCrtsh('example.com')
        report = await search.process()
        assert report is None
        assert set(await search.get_hostnames()) == {'a.example.com', 'b.example.com', 'c.example.com', 'd.example.com'}

    @pytest.mark.asyncio
    async def test_bare_wildcard_line_is_dropped(self, monkeypatch):
        _patch_fetch(monkeypatch, [{'name_value': 'a.example.test\n*.\nb.example.test'}])
        search = crtsh.SearchCrtsh('example.test')
        report = await search.process()
        assert report is None
        assert set(await search.get_hostnames()) == {'a.example.test', 'b.example.test'}

    @pytest.mark.asyncio
    async def test_numeric_prefixed_entries_are_preserved(self, monkeypatch):
        _patch_fetch(monkeypatch, [{'name_value': '1234.example.com'}, {'name_value': 'good.example.com'}])
        search = crtsh.SearchCrtsh('example.com')
        report = await search.process()
        assert report is None
        assert set(await search.get_hostnames()) == {'1234.example.com', 'good.example.com'}

    @pytest.mark.asyncio
    async def test_empty_response_returns_no_hostnames(self, monkeypatch):
        fetches = _patch_fetch(monkeypatch, [])
        delays = _patch_sleep(monkeypatch)
        search = crtsh.SearchCrtsh('example.com')
        report = await search.process()

        assert report is None
        assert len(fetches) == 1
        assert delays == []
        assert await search.get_hostnames() == []

    @pytest.mark.asyncio
    async def test_failed_fetches_are_retried_with_delay(self, monkeypatch):
        import theHarvester.lib.core as core_module

        payloads = iter([None, None, FetcherResponse([{'name_value': 'api.example.com'}], 200, {})])
        fetch_count = 0

        async def fake_fetch_all(urls, headers=None, proxy=False, json=False, include_metadata=False):
            nonlocal fetch_count
            fetch_count += 1
            assert include_metadata is True
            return [next(payloads)]

        monkeypatch.setattr(core_module.AsyncFetcher, 'fetch_all', staticmethod(fake_fetch_all), raising=True)
        delays = _patch_sleep(monkeypatch)

        search = crtsh.SearchCrtsh('example.com')
        report = await search.process()

        assert fetch_count == 3
        assert delays == [2, 2]
        assert await search.get_hostnames() == ['api.example.com']
        assert report is None

    @pytest.mark.asyncio
    async def test_exhausted_http_failures_are_reported(self, monkeypatch):
        fetch_count = 0

        async def fake_fetch_all(urls, headers=None, proxy=False, json=False, include_metadata=False):
            nonlocal fetch_count
            fetch_count += 1
            assert json is True
            assert include_metadata is True
            return [FetcherResponse(body='bad gateway', status=502, headers={})]

        monkeypatch.setattr(crtsh.AsyncFetcher, 'fetch_all', fake_fetch_all)
        delays = _patch_sleep(monkeypatch)
        search = crtsh.SearchCrtsh('example.com')

        report = await search.process()

        assert fetch_count == 3
        assert delays == [2, 2]
        assert await search.get_hostnames() == []
        assert report.status == 'failed'
        assert report.stop_reason == 'http-502'

    @pytest.mark.asyncio
    async def test_cancellation_propagates(self, monkeypatch):
        async def fake_fetch_all(*_args, **_kwargs):
            raise asyncio.CancelledError

        monkeypatch.setattr(crtsh.AsyncFetcher, 'fetch_all', fake_fetch_all)
        search = crtsh.SearchCrtsh('example.com')

        with pytest.raises(asyncio.CancelledError):
            await search.process(proxy=True)

    @pytest.mark.asyncio
    async def test_stalled_provider_is_bounded_and_reported(self, monkeypatch):
        async def fake_fetch_all(*_args, **_kwargs):
            await asyncio.Event().wait()

        monkeypatch.setattr(crtsh.AsyncFetcher, 'fetch_all', fake_fetch_all)
        monkeypatch.setattr(crtsh.SearchCrtsh, 'RUNTIME_SECONDS', 0.01)
        search = crtsh.SearchCrtsh('example.com')

        report = await asyncio.wait_for(search.process(), timeout=1.0)

        assert await search.get_hostnames() == []
        assert report.status == 'failed'
        assert report.stop_reason == 'runtime-limit'

    @pytest.mark.asyncio
    async def test_missing_name_value_key_is_handled(self, monkeypatch):
        fetches = _patch_fetch(monkeypatch, [{'issuer_ca_id': 1}])
        delays = _patch_sleep(monkeypatch)
        search = crtsh.SearchCrtsh('example.com')
        report = await search.process()

        assert report is not None
        assert report.status == 'failed'
        assert report.stop_reason == 'invalid-response'
        assert len(fetches) == 1
        assert delays == []
        assert await search.get_hostnames() == []


class TestCrtshIntegration:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('payload', 'status', 'reason'),
        [
            pytest.param([{'name_value': '*.'}], 'failed', 'invalid-response', id='bare-wildcard-only'),
            pytest.param([], 'completed', 'no-results', id='empty-response'),
        ],
    )
    async def test_source_outcome_with_no_hostnames(self, monkeypatch, payload, status, reason):
        _patch_fetch(monkeypatch, payload)
        outcome = await run_source(SourceRequest('crtsh', 'example.test', 10, 0, False, True))

        assert outcome.execution.status == status
        assert outcome.execution.stop_reason == reason
        assert outcome.execution.result_count == 0
        assert outcome.observations == ()

    def test_source_catalog_lists_crtsh(self):
        from theHarvester.lib.source_catalog import SOURCE_SPECS

        assert 'crtsh' in SOURCE_SPECS


pytestmark = pytest.mark.provider_contract('crtsh')
