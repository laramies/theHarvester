import asyncio
import logging
from urllib.parse import unquote_plus, urlencode, urlsplit

from theHarvester.discovery.provider_response import provider_http_error
from theHarvester.lib.core import AsyncFetcher, Core, FetcherResponse, ProxyUnavailableError
from theHarvester.lib.hostnames import normalize_hostname
from theHarvester.lib.source_execution import SourceExecutionReport

logger = logging.getLogger(__name__)


class SearchWaybackarchive:
    """Use the Internet Archive Wayback CDX API to find historical subdomains.

    API documentation: https://github.com/internetarchive/wayback/tree/master/wayback-cdx-server
    """

    PAGE_SIZE = 1000
    RUNTIME_SECONDS = 30.0

    def __init__(self, word, limit: int | None = 500) -> None:
        self.word = normalize_hostname(word)
        self.limit = max(limit, 0) if limit is not None else None
        self.totalhosts: set = set()
        self.proxy = False
        self.hostname = 'https://web.archive.org'

    def _extract_domain_from_url(self, url: str) -> str:
        """Return the hostname from a URL."""
        if not url:
            return ''
        try:
            parsed = urlsplit(url if '://' in url else f'//{url}')
            hostname = (parsed.hostname or '').rstrip('.').lower()
        except ValueError:
            return ''
        if len(hostname) > 253 or any(
            not label
            or len(label) > 63
            or label.startswith('-')
            or label.endswith('-')
            or not all(character.isascii() and (character.isalnum() or character == '-') for character in label)
            for label in hostname.split('.')
        ):
            return ''
        return hostname

    @staticmethod
    def _parse_page(payload: object) -> tuple[list[str], str | None] | None:
        if not isinstance(payload, str) or payload.lstrip().startswith('<'):
            return None

        body, separator, continuation = payload.replace('\r\n', '\n').rpartition('\n\n')
        if not separator:
            return payload.splitlines(), None

        continuation_lines = [line.strip() for line in continuation.splitlines() if line.strip()]
        return body.splitlines(), continuation_lines[0] if len(continuation_lines) == 1 else None

    async def _search_pattern(self, pattern: str, headers: dict[str, str], session) -> SourceExecutionReport | None:
        resume_key: str | None = None
        seen_resume_keys: set[str] = set()
        page_number = 0
        while True:
            page_number += 1
            query = {
                'url': pattern,
                'fl': 'original',
                'collapse': 'urlkey',
                'limit': self.PAGE_SIZE,
                'showResumeKey': 'true',
            }
            if resume_key is not None:
                query['resumeKey'] = unquote_plus(resume_key)

            url = f'{self.hostname}/cdx/search/cdx?{urlencode(query)}'
            response = await AsyncFetcher.fetch_all([url], headers=headers, session=session, include_metadata=True)
            if not response or not isinstance(response, list):
                logger.info(f'Wayback Archive returned an invalid response container for pattern {pattern}')
                return SourceExecutionReport('failed', 'invalid-response')
            page = response[0]
            if not isinstance(page, FetcherResponse):
                logger.info(f'Wayback Archive request failed for pattern {pattern}')
                return SourceExecutionReport('failed', 'transport-error')
            if error := provider_http_error(page):
                logger.info(f'Wayback Archive request failed with HTTP {page.status} for pattern {pattern}')
                return SourceExecutionReport(*error)
            if not page.body:
                logger.info(f'Wayback Archive returned no page data for pattern {pattern}')
                return None

            parsed = self._parse_page(page.body)
            if parsed is None:
                logger.info(f'Wayback Archive returned invalid page data for pattern {pattern}; stopping pagination')
                return SourceExecutionReport('failed', 'invalid-response')
            lines, next_resume_key = parsed
            for line in lines:
                if not line:
                    continue
                domain = self._extract_domain_from_url(line.strip())
                if domain.endswith(f'.{self.word}') or domain == self.word:
                    self.totalhosts.add(domain)
                    if self.limit is not None and len(self.totalhosts) >= self.limit:
                        return SourceExecutionReport('completed', 'result-limit')

            if page_number == 1 or page_number % 10 == 0:
                logger.info(f'Wayback Archive page {page_number}: hosts={len(self.totalhosts)}')

            if next_resume_key is None:
                return None
            if next_resume_key in seen_resume_keys:
                return SourceExecutionReport('failed', 'repeated-cursor')
            seen_resume_keys.add(next_resume_key)
            resume_key = next_resume_key

    async def do_search(self) -> SourceExecutionReport | None:
        if self.limit == 0:
            return None
        try:
            headers = {'User-agent': Core.get_user_agent()}
            degraded: SourceExecutionReport | None = None
            async with AsyncFetcher.open_session(headers=headers, proxy=self.proxy) as session:
                try:
                    async with asyncio.timeout(self.RUNTIME_SECONDS):
                        for pattern in (f'*.{self.word}', f'{self.word}/*'):
                            try:
                                outcome = await self._search_pattern(pattern, headers, session)
                            except Exception as e:
                                degraded = degraded or SourceExecutionReport('failed', 'request-error')
                                logger.info(f'Wayback Archive API error for pattern {pattern}: {e}')
                                continue
                            if outcome is not None and outcome.status == 'completed':
                                if degraded is None:
                                    return outcome
                                break
                            if outcome is not None:
                                degraded = degraded or outcome
                except TimeoutError:
                    logger.info(
                        f'Wayback Archive runtime limit reached after {self.RUNTIME_SECONDS:g}s; '
                        f'preserved {len(self.totalhosts)} hosts'
                    )
                    return SourceExecutionReport('partial' if self.totalhosts else 'failed', 'runtime-limit')
            if degraded is not None:
                return degraded
        except ProxyUnavailableError:
            return SourceExecutionReport('failed', 'proxy-unavailable')
        except Exception as e:
            logger.info(f'Wayback Archive API error: {e}')
            return SourceExecutionReport('failed', 'unexpected-error')
        return None

    async def get_hostnames(self) -> set:
        return self.totalhosts

    async def process(self, proxy: bool = False) -> SourceExecutionReport | None:
        self.proxy = proxy
        return await self.do_search()
