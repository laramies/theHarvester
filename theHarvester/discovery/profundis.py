from __future__ import annotations

import json
from typing import Literal

from theHarvester.discovery.constants import MissingKey
from theHarvester.discovery.provider_response import provider_http_error
from theHarvester.lib.core import AsyncFetcher, Core, FetcherResponse, ResponseStreamError
from theHarvester.lib.hostnames import normalize_hostname, normalize_scoped_hostname
from theHarvester.lib.source_execution import SourceExecutionReport


class SearchProfundis:
    URL = 'https://api.profundis.io/api/v2/common/data/subdomains'

    def __init__(self, word: str, limit: int | None) -> None:
        self.word = normalize_hostname(word)
        if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0):
            raise ValueError('Profundis limit must be a positive integer or None')
        self.limit = limit
        key, max_credits = Core.profundis_settings()
        if not isinstance(key, str) or not key.strip():
            raise MissingKey('profundis')
        self.key = key.strip()
        if isinstance(max_credits, bool) or not isinstance(max_credits, int) or not 1 <= max_credits <= 100000:
            raise ValueError('Profundis max_credits must be an integer between 1 and 100000')
        self.max_credits = max_credits
        self.totalhosts: set[str] = set()

    @staticmethod
    def _control(line: str) -> SourceExecutionReport | Literal['final-credits'] | None:
        try:
            record = json.loads(line)
        except ValueError, RecursionError:
            return SourceExecutionReport('failed', 'invalid-response')
        if not isinstance(record, dict):
            return SourceExecutionReport('failed', 'invalid-response')
        if record.get('code') == 'Q2014':
            return SourceExecutionReport('failed', 'credit-or-access-blocked')
        if record.get('code') == 'Q2015':
            return SourceExecutionReport('partial', 'usage-limit')
        if any(field in record for field in ('code', 'error', 'notice')):
            return SourceExecutionReport('failed', 'provider-error')
        match record.get('type'):
            case 'heartbeat':
                return None
            case 'enumeration':
                partial = record.get('partial', False)
                if not isinstance(partial, bool):
                    return SourceExecutionReport('failed', 'invalid-response')
                return SourceExecutionReport('partial', 'incomplete-enumeration') if partial else None
            case 'credits':
                capped = record.get('capped') is True
                if 'credits_charged' not in record and not capped:
                    return None
                charged = record.get('credits_charged')
                if type(charged) is not int or charged < 0:
                    return SourceExecutionReport('failed', 'invalid-response')
                if capped:
                    return SourceExecutionReport('partial', 'credit-limit')
                return 'final-credits'
            case _:
                return SourceExecutionReport('failed', 'invalid-response')

    async def process(self, proxy: bool = False) -> SourceExecutionReport | None:
        report = None
        truncated = False
        saw_final_credits = False
        try:
            async with AsyncFetcher.stream_records(
                self.URL,
                method='POST',
                framing='ndjson',
                headers={'X-API-KEY': self.key, 'Accept': 'text/event-stream'},
                json_body={'domain': self.word, 'max_credits': self.max_credits, 'source': 'theHarvester'},
                proxy=proxy,
            ) as response:
                if response.status == 402:
                    return SourceExecutionReport('failed', 'credit-or-access-blocked')
                if error := provider_http_error(FetcherResponse(None, response.status, response.headers)):
                    return SourceExecutionReport(*error)
                media_type = response.headers.get('content-type', '').partition(';')[0].strip().lower()
                if response.status != 200 or media_type != 'text/event-stream':
                    return SourceExecutionReport('failed', 'invalid-response')
                async for raw in response:
                    line = raw.strip()
                    if not line:
                        continue
                    if line.startswith(('{', '[')):
                        control = self._control(line)
                        if control == 'final-credits':
                            saw_final_credits = True
                        elif control is not None:
                            if report is None or control.status == 'failed' or report.stop_reason == 'incomplete-enumeration':
                                report = control
                        continue
                    try:
                        hostname = normalize_hostname(line)
                    except ValueError:
                        report = SourceExecutionReport('failed', 'invalid-response')
                        continue
                    if hostname == self.word or hostname in self.totalhosts:
                        continue
                    if normalize_scoped_hostname(hostname, self.word) is None:
                        continue
                    if self.limit is not None and len(self.totalhosts) >= self.limit:
                        truncated = True
                        continue
                    self.totalhosts.add(hostname)
        except ResponseStreamError as error:
            return SourceExecutionReport('failed', error.reason)
        if not saw_final_credits and (report is None or report.stop_reason == 'incomplete-enumeration'):
            return SourceExecutionReport('failed', 'invalid-response')
        if report is not None:
            return report
        if truncated:
            return SourceExecutionReport('completed', 'result-limit')
        return None

    async def get_hostnames(self) -> set[str]:
        return self.totalhosts
