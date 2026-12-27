from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit

from theHarvester.discovery.provider_response import provider_http_error
from theHarvester.lib.core import AsyncFetcher, ProxyUnavailableError, ResponseStreamError
from theHarvester.lib.hostnames import normalize_hostname, normalize_scoped_hostname
from theHarvester.lib.source_execution import SourceExecutionReport

if TYPE_CHECKING:
    import aiohttp

logger = logging.getLogger(__name__)


class SearchVantaPrism:
    """List the subdomains and login URLs of a domain that VantaPrism found in infostealer logs.

    The provider answers for the registrable domain, so results are filtered to the exact target.
    Subdomains come back in full. URLs are the most used ones only, so a list that reaches the
    provider's cap is reported as partial coverage.

    Only hostnames and URLs are kept. A URL is reduced to its scheme, host, port and path: user info,
    query string and fragment are removed before it is stored. Other response fields are discarded.
    """

    API_URL = 'https://api.vantaprism.io/v1/osint'
    MAX_URLS_PER_LIST = 20

    def __init__(self, word: str) -> None:
        self.word = normalize_hostname(word)
        self.hostnames: set[str] = set()
        self.urls: set[str] = set()

    async def process(self, proxy: bool = False) -> SourceExecutionReport | None:
        try:
            async with AsyncFetcher.open_session(proxy=proxy, request_timeout=30) as session:
                return await self._search(session)
        except ProxyUnavailableError:
            return SourceExecutionReport('failed', 'proxy-unavailable')
        except ResponseStreamError as error:
            return SourceExecutionReport('failed', error.reason)
        except Exception as error:
            logger.info('VantaPrism search failed: %s', type(error).__name__)
            return SourceExecutionReport('failed', 'transport-error')

    async def _search(self, session: aiohttp.ClientSession) -> SourceExecutionReport | None:
        domain = await self._get(session, 'domain')
        if isinstance(domain, SourceExecutionReport):
            return domain
        if domain is None:
            return None
        subdomains = domain.get('subdomains')
        if not isinstance(subdomains, list):
            return SourceExecutionReport('failed', 'invalid-response')
        malformed = self._add_hostnames(subdomains)

        top_urls = await self._get(session, 'domain/urls')
        if isinstance(top_urls, SourceExecutionReport):
            return top_urls
        if top_urls is None:
            return SourceExecutionReport('failed', 'invalid-response')
        capped = False
        for key in ('employee_urls', 'user_urls'):
            entries = top_urls.get(key)
            if not isinstance(entries, list):
                malformed = True
                continue
            malformed = self._add_urls(entries) or malformed
            capped = capped or len(entries) >= self.MAX_URLS_PER_LIST

        if malformed:
            return SourceExecutionReport('failed', 'invalid-response')
        return SourceExecutionReport('partial', 'result-cap') if capped else None

    async def _get(self, session: aiohttp.ClientSession, path: str) -> dict[str, Any] | SourceExecutionReport | None:
        """Return the answer's ``data`` object, or None when the provider has no record of the domain."""
        response = await AsyncFetcher.fetch_json(f'{self.API_URL}/{path}', session=session, params={'value': self.word})
        if error := provider_http_error(response):
            return SourceExecutionReport(*error)
        body = response.body
        if not isinstance(body, dict) or 'data' not in body:
            return SourceExecutionReport('failed', 'invalid-response')
        data = body['data']
        if data is not None and not isinstance(data, dict):
            return SourceExecutionReport('failed', 'invalid-response')
        return data

    def _add_hostnames(self, names: list[Any]) -> bool:
        """Keep the in-scope names and report whether any entry was malformed."""
        malformed = False
        for name in names:
            if not isinstance(name, str):
                malformed = True
            elif hostname := normalize_scoped_hostname(name, self.word):
                self.hostnames.add(hostname)
        return malformed

    def _add_urls(self, entries: list[Any]) -> bool:
        """Keep the in-scope web URLs, reduced to scheme, host, port and path, and report any malformed entry."""
        malformed = False
        for entry in entries:
            url = entry.get('url') if isinstance(entry, dict) else None
            if not isinstance(url, str):
                malformed = True
                continue
            try:
                parsed = urlsplit(url)
                port = parsed.port
            except ValueError:
                malformed = True
                continue
            hostname = normalize_scoped_hostname(parsed.hostname, self.word)
            if parsed.scheme not in {'http', 'https'} or hostname is None:
                continue
            netloc = hostname if port is None else f'{hostname}:{port}'
            self.urls.add(urlunsplit((parsed.scheme, netloc, parsed.path, '', '')))
        return malformed

    async def get_hostnames(self) -> set[str]:
        return self.hostnames

    async def get_urls(self) -> set[str]:
        return self.urls
