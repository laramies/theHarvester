from __future__ import annotations

import logging

from theHarvester.discovery.constants import MissingKey
from theHarvester.discovery.provider_response import provider_http_error
from theHarvester.lib.core import AsyncFetcher, Core, ProxyUnavailableError, ResponseStreamError
from theHarvester.lib.hostnames import normalize_hostname, normalize_scoped_hostname
from theHarvester.lib.source_execution import SourceExecutionReport

logger = logging.getLogger(__name__)


class SearchWhoisFreaks:
    URL = 'https://api.whoisfreaks.com/v1.0/subdomains'
    PAGE_SIZE = 100

    def __init__(self, word: str, limit: int | None) -> None:
        if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0):
            raise ValueError('WhoisFreaks limit must be a positive integer')
        self.word = word
        self.limit = limit
        key = Core.whoisfreaks_key()
        if not isinstance(key, str) or not key.strip():
            raise MissingKey('whoisfreaks')
        self.key = key.strip()
        self.total_results: set[str] = set()
        self.proxy = False

    async def do_search(self) -> SourceExecutionReport | None:
        # The limit caps logical page requests at the number of full pages it needs.
        # A short page can leave the result limit unmet when the request cap is reached.
        max_requests = None if self.limit is None else -(-self.limit // self.PAGE_SIZE)
        page = 1
        records_seen = 0
        report = None
        async with AsyncFetcher.open_session(proxy=self.proxy) as session:
            while True:
                response = await AsyncFetcher.fetch_json(
                    self.URL,
                    session=session,
                    params={'apiKey': self.key, 'domain': self.word, 'page': str(page)},
                )
                if error := provider_http_error(response):
                    return SourceExecutionReport(*error)
                body = response.body
                if not isinstance(body, dict) or body.get('status') is not True:
                    return SourceExecutionReport('failed', 'invalid-response')
                page_rows = body.get('subdomains')
                total_pages = body.get('total_pages')
                current_page = body.get('current_page')
                # The provider echoes the requested page number, also on a zero-record
                # answer. Any other value means the page cannot be trusted, so its
                # total_pages is not read as the end of the results.
                if (
                    not isinstance(page_rows, list)
                    or isinstance(total_pages, bool)
                    or not isinstance(total_pages, int)
                    or total_pages < 0
                    or isinstance(current_page, bool)
                    or not isinstance(current_page, int)
                    or current_page != page
                ):
                    return report or SourceExecutionReport('failed', 'invalid-response')

                rows = page_rows if self.limit is None else page_rows[: self.limit - records_seen]
                records_seen += len(rows)
                for row in rows:
                    if not isinstance(row, dict) or not isinstance(row.get('subdomain'), str):
                        report = SourceExecutionReport('failed', 'invalid-response')
                        continue
                    name = row['subdomain']
                    if hostname := normalize_scoped_hostname(name, self.word):
                        self.total_results.add(hostname)
                    else:
                        # Valid names outside the chosen scope are filtered, while
                        # invalid names indicate incomplete provider evidence.
                        try:
                            normalize_hostname(name)
                        except ValueError:
                            report = SourceExecutionReport('failed', 'invalid-response')

                exhausted = not page_rows or page >= total_pages
                limit_reached = self.limit is not None and records_seen >= self.limit
                # Rows or pages left unread because of the limit; reaching the limit
                # exactly on the last row of the last page is a normal completion.
                if len(rows) < len(page_rows) or (limit_reached and not exhausted):
                    return report or SourceExecutionReport('completed', 'result-limit')
                if exhausted:
                    break
                if max_requests is not None and page >= max_requests:
                    return report or SourceExecutionReport('partial', 'request-limit')
                page += 1
        return report

    async def get_hostnames(self) -> set[str]:
        return self.total_results

    async def process(self, proxy: bool = False) -> SourceExecutionReport | None:
        self.proxy = proxy
        try:
            return await self.do_search()
        except ProxyUnavailableError:
            return SourceExecutionReport('failed', 'proxy-unavailable')
        except ResponseStreamError as error:
            status = 'partial' if error.reason == 'response-limit' else 'failed'
            return SourceExecutionReport(status, error.reason)
        except Exception as error:
            logger.info('WhoisFreaks search failed: %s', type(error).__name__)
            return SourceExecutionReport('failed', 'transport-error')
