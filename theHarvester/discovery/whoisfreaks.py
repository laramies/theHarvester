from __future__ import annotations

import logging

from theHarvester.discovery.constants import MissingKey
from theHarvester.discovery.provider_response import provider_http_error
from theHarvester.lib.core import AsyncFetcher, Core, FetcherResponse
from theHarvester.lib.hostnames import normalize_scoped_hostname
from theHarvester.lib.source_execution import SourceExecutionReport

logger = logging.getLogger(__name__)


class SearchWhoisFreaks:
    URL = 'https://api.whoisfreaks.com/v1.0/subdomains'

    def __init__(self, word: str, limit: int | None) -> None:
        if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0):
            raise ValueError('WhoisFreaks limit must be a positive integer')
        self.word = word
        self.limit = limit
        self.key = Core.whoisfreaks_key()
        if not isinstance(self.key, str) or not self.key.strip():
            raise MissingKey('whoisfreaks')
        self.total_results: set[str] = set()
        self.proxy = False

    async def do_search(self) -> SourceExecutionReport | None:
        page = 1
        records_seen = 0
        report = None
        async with AsyncFetcher.open_session(proxy=self.proxy) as session:
            while self.limit is None or records_seen < self.limit:
                response = await AsyncFetcher.fetch(
                    session=session,
                    url=self.URL,
                    params={'apiKey': self.key, 'domain': self.word, 'page': str(page)},
                    json=True,
                    include_metadata=True,
                )
                if error := provider_http_error(response):
                    return SourceExecutionReport(*error)
                assert isinstance(response, FetcherResponse)
                body = response.body
                if not isinstance(body, dict) or body.get('status') is not True:
                    return SourceExecutionReport('failed', 'invalid-response')
                rows = body.get('subdomains')
                total_pages = body.get('total_pages')
                if (
                    not isinstance(rows, list)
                    or isinstance(total_pages, bool)
                    or not isinstance(total_pages, int)
                    or total_pages < 0
                ):
                    return SourceExecutionReport('failed', 'invalid-response')

                remaining = self.limit - records_seen if self.limit is not None else len(rows)
                rows = rows[:remaining]
                records_seen += len(rows)
                for row in rows:
                    if not isinstance(row, dict) or not isinstance(row.get('subdomain'), str):
                        report = SourceExecutionReport('failed', 'invalid-response')
                        continue
                    if hostname := normalize_scoped_hostname(row['subdomain'], self.word):
                        self.total_results.add(hostname)
                if not rows or page >= total_pages:
                    break
                page += 1
        return report

    async def get_hostnames(self) -> set[str]:
        return self.total_results

    async def process(self, proxy: bool = False) -> SourceExecutionReport | None:
        self.proxy = proxy
        try:
            return await self.do_search()
        except Exception as error:
            logger.info('WhoisFreaks search failed: %s', type(error).__name__)
            return SourceExecutionReport('failed', 'transport-error')
