"""Check common API paths on an authorized target."""

import asyncio
import hashlib
import json
import logging
import math
import random
import re
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import quote, urljoin, urlparse
from uuid import uuid4

import aiohttp

from theHarvester.lib.cancellation import drain_tasks_after_cancellation
from theHarvester.lib.core import DATA_DIR, AsyncFetcher, Core, FetcherResponse, ResponseStreamError

logger = logging.getLogger(__name__)
_DIAGNOSTIC_RESPONSE_HEADERS = {
    'allow',
    'content-encoding',
    'content-length',
    'content-type',
    'location',
    'retry-after',
    'www-authenticate',
}
_MISSING_ENDPOINT_STATUSES = frozenset({404, 410})
_PATH_REFLECTION_PLACEHOLDER = '<th-path>'
_PATH_REFLECTION_PLACEHOLDER_BYTES = _PATH_REFLECTION_PLACEHOLDER.encode('ascii')


@dataclass(frozen=True, slots=True)
class _ResponseFingerprint:
    status: int
    content_type: str
    location: str
    body_size: int
    body_sha256: str
    body_truncated: bool


@dataclass(frozen=True, slots=True)
class _CatchallBaseline:
    fingerprint: _ResponseFingerprint
    reflects_path: bool
    match_body_hash: bool
    min_body_size: int
    max_body_size: int
    json_keys: frozenset[str] | None = None


def _extract_response_bytes(response: object) -> bytes:
    try:
        content_value = getattr(response, 'body', getattr(response, 'content', b''))
        content = content_value.encode() if isinstance(content_value, str) else content_value
        return content if isinstance(content, bytes) else b''
    except TypeError, AttributeError:
        return b''


def _extract_response_headers(response: object) -> dict[str, str]:
    try:
        return dict(getattr(response, 'headers', {}))
    except TypeError, ValueError, AttributeError:
        return {}


def _path_variants(path: str) -> tuple[str, ...]:
    if not path or path == '/':
        return ()
    candidates = [
        quote(path, safe=''),
        quote(path, safe='/'),
        path,
        path.rstrip('/'),
        path.lstrip('/'),
        path.strip('/'),
    ]
    return tuple(sorted({item for item in candidates if item}, key=len, reverse=True))


def _normalize_text_reflection(text: str, path: str) -> str:
    if not text:
        return text
    normalized = text
    for variant in _path_variants(path):
        normalized = normalized.replace(variant, _PATH_REFLECTION_PLACEHOLDER)
    return normalized


def _normalize_bytes_reflection(data: bytes, path: str) -> bytes:
    if not data:
        return data
    normalized = data
    for variant in _path_variants(path):
        normalized = normalized.replace(variant.encode('utf-8'), _PATH_REFLECTION_PLACEHOLDER_BYTES)
    return normalized


def _response_reflects_token(body: bytes, location: str, path: str) -> bool:
    token = path.strip('/')
    if not token:
        return False
    return token.encode('utf-8') in body or token in location


def _json_dict_keys(body: bytes) -> frozenset[str] | None:
    if not body:
        return None
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError, TypeError, UnicodeDecodeError:
        return None
    if not isinstance(parsed, dict):
        return None
    return frozenset(key for key in parsed if isinstance(key, str))


def _build_response_fingerprint(
    path: str,
    response: object,
    *,
    body_truncated: bool,
    normalize_reflection: bool,
) -> tuple[_ResponseFingerprint, bytes]:
    status = getattr(response, 'status', 0)
    headers = _extract_response_headers(response)
    raw_content_type = next((value for name, value in headers.items() if name.casefold() == 'content-type'), '')
    content_type = raw_content_type.split(';', 1)[0].strip().casefold()
    raw_location = next((value for name, value in headers.items() if name.casefold() == 'location'), '')
    location = _normalize_text_reflection(raw_location, path) if normalize_reflection else raw_location
    body = _extract_response_bytes(response)
    normalized_body = _normalize_bytes_reflection(body, path) if normalize_reflection else body
    fingerprint = _ResponseFingerprint(
        status=status,
        content_type=content_type,
        location=location,
        body_size=len(normalized_body),
        body_sha256=hashlib.sha256(normalized_body).hexdigest(),
        body_truncated=body_truncated,
    )
    return fingerprint, normalized_body


@dataclass
class EndpointResult:
    """One endpoint scan result."""

    url: str
    status_code: int = 0
    method: str = ''
    response_headers: dict[str, str] = field(default_factory=dict)
    content_type: str = ''
    content_length: int = 0
    response_time: float = 0.0
    auth_required: bool = False
    api_version: str = ''
    rate_limited: bool = False
    rate_limit_headers: dict[str, str] = field(default_factory=dict)
    security_headers: dict[str, str] = field(default_factory=dict)
    content_preview: str = ''
    body_truncated: bool = False
    interesting: bool = False
    tech_stack: list[str] = field(default_factory=list)
    parameters: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return the result as a dictionary."""
        return asdict(self)


class SearchApiEndpoints:
    """Check common API paths using only observational HTTP methods."""

    MAX_RETRIES = 2
    DEFAULT_RETRY_DELAY_SECONDS = 0.5
    MAX_RETRY_DELAY_SECONDS = 30.0
    MAX_RETRY_JITTER_SECONDS = 0.5
    MAX_REDIRECTS = 10

    def __init__(
        self,
        word: str,
        wordlist: str | None = None,
        concurrency: int = 10,
        timeout: int = 10,
        proxy: str | None = None,
        user_agent: str | None = None,
        follow_redirects: bool = True,
        verify_ssl: bool = True,
        additional_headers: dict[str, str] | None = None,
        exact_paths: bool = False,
        request_limit: int | None = None,
        runtime_seconds: float | None = None,
        response_body_limit: int = 1024 * 1024,
    ) -> None:
        """Configure an API path scan.

        Args:
            word: Hostname to scan.
            wordlist: Path to an optional endpoint wordlist.
            concurrency: Maximum number of requests in flight.
            timeout: Timeout for each request, in seconds.
            proxy: Optional HTTP proxy URL.
            user_agent: HTTP User-Agent value. The default is the shared Chrome identity.
            follow_redirects: Whether requests follow redirects.
            verify_ssl: Whether to verify TLS certificates.
            additional_headers: Extra HTTP headers to send.
            exact_paths: Check only paths listed in the configured wordlist.
            request_limit: Optional maximum requests across schema detection, endpoint methods, and retries.
            runtime_seconds: Optional maximum wall-clock runtime for the endpoint scan.
            response_body_limit: Maximum response body bytes accepted per response.

        """
        if isinstance(concurrency, bool) or not isinstance(concurrency, int) or concurrency <= 0:
            raise ValueError('concurrency must be a positive integer')
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
            raise ValueError('timeout must be a positive integer')
        if request_limit is not None and (
            isinstance(request_limit, bool) or not isinstance(request_limit, int) or request_limit <= 0
        ):
            raise ValueError('request_limit must be a positive integer')
        if runtime_seconds is not None and (
            isinstance(runtime_seconds, bool)
            or not isinstance(runtime_seconds, int | float)
            or not math.isfinite(runtime_seconds)
            or runtime_seconds <= 0
        ):
            raise ValueError('runtime_seconds must be positive')
        if isinstance(response_body_limit, bool) or not isinstance(response_body_limit, int) or response_body_limit <= 0:
            raise ValueError('response_body_limit must be a positive integer')
        self.word = word
        self.hosts: set[str] = set()
        self.endpoints: set[str] = set()
        self.found_endpoints: dict[str, EndpointResult] = {}
        self.interesting_endpoints: dict[str, EndpointResult] = {}
        self.auth_required: dict[str, EndpointResult] = {}
        self.api_versions: set[str] = set()
        self.rate_limits: dict[str, EndpointResult] = {}
        self.methods: set[str] = set()
        self.status_codes: set[int] = set()
        self.response_sizes: dict[str, int] = {}
        self.tech_stack: dict[str, list[str]] = {}
        self.schema_detected: dict[str, dict[str, Any]] = {}
        self.proxy = proxy
        self.concurrency = concurrency
        self.timeout = timeout
        self.follow_redirects = follow_redirects
        self.verify_ssl = verify_ssl
        self.user_agent = user_agent or Core.get_browser_user_agent()
        self.additional_headers = additional_headers or {}
        self._session: aiohttp.ClientSession | None = None
        self._ssl_policy = verify_ssl
        self.scan_error_type: str | None = None
        self.request_error_count = 0
        self.request_error_types: set[str] = set()
        self.request_limit = request_limit
        self.request_count = 0
        self.runtime_seconds = runtime_seconds
        self.response_body_limit = response_body_limit
        self.stop_reason: str | None = None
        self._catchall_baseline: _CatchallBaseline | None = None
        self.catchall_filtered_count = 0

        default_wordlist = DATA_DIR / 'wordlists' / 'api_endpoints.txt'
        self.wordlist = wordlist or str(default_wordlist)
        self.exact_paths = exact_paths

        self.common_api_paths = [
            '/api',
            '/api/v1',
            '/api/v2',
            '/api/v3',
            '/api/latest',
            '/api/beta',
            '/rest',
            '/rest/v1',
            '/rest/v2',
            '/rest/api',
            '/restapi',
            '/api/rest',
            '/service',
            '/services',
            '/service-api',
            '/api-service',
            '/api-gateway',
            '/gateway',
            '/api-proxy',
            '/apis',
            '/graphql',
            '/gql',
            '/graph',
            '/graphiql',
            '/graphql-api',
            '/graphql/console',
            '/graphql-console',
            '/graphql-playground',
            '/graphql-explorer',
            '/graphql/explorer',
            '/swagger',
            '/swagger-ui',
            '/swagger-ui.html',
            '/swagger-resources',
            '/swagger.json',
            '/swagger.yaml',
            '/swagger-config',
            '/api-docs',
            '/api-docs.json',
            '/api/swagger',
            '/api/docs',
            '/docs/api',
            '/documentation',
            '/openapi',
            '/openapi.json',
            '/openapi.yaml',
            '/docs',
            '/redoc',
            '/apidoc',
            '/schema',
            '/api-explorer',
            '/api-reference',
            '/v1',
            '/v2',
            '/v3',
            '/v4',
            '/v5',
            '/v1.0',
            '/v2.0',
            '/v3.0',
            '/version',
            '/versions',
            '/api/versions',
            '/api-version',
            '/auth',
            '/oauth',
            '/oauth2',
            '/oauth/token',
            '/oauth/authorize',
            '/identity',
            '/login',
            '/signin',
            '/signup',
            '/register',
            '/token',
            '/jwt',
            '/auth/token',
            '/api/auth',
            '/api/login',
            '/api/logout',
            '/oidc',
            '/connect/token',
            '/connect/authorize',
            '/api/access-token',
            '/auth/refresh',
            '/2fa',
            '/mfa',
            '/api/authenticate',
            '/sso',
            '/users',
            '/api/users',
            '/accounts',
            '/api/accounts',
            '/profiles',
            '/api/profiles',
            '/members',
            '/api/members',
            '/api/me',
            '/api/user',
            '/health',
            '/healthcheck',
            '/health-check',
            '/status',
            '/api/status',
            '/metrics',
            '/prometheus',
            '/monitoring',
            '/stats',
            '/statistics',
            '/ping',
            '/alive',
            '/readiness',
            '/liveness',
            '/heartbeat',
            '/data',
            '/database',
            '/query',
            '/search',
            '/api/search',
            '/filter',
            '/api/data',
            '/export',
            '/import',
            '/backup',
            '/restore',
            '/admin',
            '/admin/api',
            '/management',
            '/manage',
            '/console',
            '/dashboard',
            '/control',
            '/panel',
            '/administrator',
            '/sys',
            '/app',
            '/application',
            '/mobile-api',
            '/web-api',
            '/public-api',
            '/internal-api',
            '/private-api',
            '/external-api',
            '/partner-api',
            '/files',
            '/api/files',
            '/upload',
            '/api/upload',
            '/download',
            '/media',
            '/images',
            '/documents',
            '/attachments',
            '/assets',
            '/webhooks',
            '/hooks',
            '/callback',
            '/integration',
            '/integrations',
            '/api/webhooks',
            '/events',
            '/notifications',
            '/feeds',
            '/subscriptions',
            '/config',
            '/settings',
            '/preferences',
            '/options',
            '/system',
            '/info',
            '/about',
            '/help',
            '/support',
            '/contact',
            '/api.php',
            '/api.asp',
            '/api.jsp',
            '/api.do',
            '/api.json',
            '/api.xml',
            '/rpc',
            '/soap',
            '/ws',
            '/webservice',
            '/jsonrpc',
            '/api/soap',
            '/soap/api',
            '/xml-rpc',
            '/wsdl',
            '/asmx',
            '/products',
            '/orders',
            '/cart',
            '/checkout',
            '/payment',
            '/catalog',
            '/inventory',
            '/api/products',
            '/api/orders',
            '/content',
            '/posts',
            '/articles',
            '/pages',
            '/comments',
            '/tags',
            '/categories',
            '/api/content',
            '/api/posts',
            '/analytics',
            '/reports',
            '/reporting',
            '/logs',
            '/audit',
            '/tracking',
            '/api/reports',
            '/api/analytics',
            '/api/logs',
            '/api/facebook',
            '/api/google',
            '/api/twitter',
            '/api/github',
            '/api/stripe',
            '/api/paypal',
            '/api/aws',
            '/api/azure',
            '/mobile',
            '/app/api',
            '/api/mobile',
            '/api/app',
            '/api/ios',
            '/api/android',
            '/test',
            '/demo',
            '/sample',
            '/example',
            '/sandbox',
            '/dev',
            '/staging',
            '/beta',
            '/alpha',
            '/development',
            '/testing',
        ]

        self.tech_patterns = {
            'graphql': [r'{"data":', r'"errors":', r'"query":', r'graphql'],
            'swagger': [r'swagger', r'openapi', r'api-docs'],
            'oauth': [r'oauth', r'token', r'authorize', r'access_token'],
            'jwt': [r'jwt', r'bearer', r'authorization'],
            'rest': [r'rest', r'/v\d+/', r'application/json'],
            'soap': [r'soap', r'xml', r'wsdl', r'xmlns'],
            'grpc': [r'grpc', r'protocol-buffers'],
        }

        self.results: list[EndpointResult] = []

        self.logger = logger

    async def do_search(self) -> None:
        """Check common paths with GET, HEAD, and OPTIONS."""
        self.scan_error_type = None
        self.request_error_count = 0
        self.request_error_types.clear()
        self.request_count = 0
        self.stop_reason = None
        self._catchall_baseline = None
        self.catchall_filtered_count = 0
        connector: aiohttp.BaseConnector | None = None
        session: aiohttp.ClientSession | None = None
        cancellation: asyncio.CancelledError | None = None
        close_error: BaseException | None = None
        deadline = None if self.runtime_seconds is None else asyncio.get_running_loop().time() + self.runtime_seconds
        try:
            self.logger.info(f'Starting API endpoint scan for {self.word}')

            endpoints = self._load_wordlist()
            if not endpoints:
                self.logger.warning(f'No endpoints found in wordlist: {self.wordlist}')
                endpoints = []

            if not self.exact_paths:
                endpoints.extend(self.common_api_paths)
            endpoints = list(dict.fromkeys(endpoints))
            if not endpoints:
                return
            worker_count = min(self.concurrency, len(endpoints))
            self._ssl_policy = self.verify_ssl
            if not (self.proxy and self.proxy.startswith('socks5://')):
                connector = aiohttp.TCPConnector(
                    limit=worker_count,
                    limit_per_host=worker_count,
                    ssl=self._ssl_policy,
                )
            session = await AsyncFetcher.create_session(
                headers=self._get_headers(),
                proxy=self.proxy,
                request_timeout=self.timeout,
                verify=self.verify_ssl,
                connector=connector,
            )
            self._session = session

            self._claim_request()
            async with asyncio.timeout_at(deadline):
                schema = await self._detect_schema(endpoints[0]) if self.exact_paths else await self._detect_schema()
            self.logger.info(f'Detected schema for {self.word}: {schema}')

            if not self.exact_paths:
                async with asyncio.timeout_at(deadline):
                    await self._probe_catchall_control(schema, endpoints)
                if self.stop_reason is not None or self.request_error_count:
                    return

            self.logger.info(f'Prepared {len(endpoints)} endpoints to scan with concurrency {self.concurrency}')
            urls = [f'{schema}://{self.word}{endpoint}' for endpoint in endpoints]
            job_indexes = iter(range(len(urls)))

            async def worker() -> None:
                for index in job_indexes:
                    await self._check_endpoint(urls[index])

            workers = [asyncio.create_task(worker(), name=f'api-endpoint-worker-{index}') for index in range(worker_count)]
            worker_error: BaseException | None = None
            try:
                async with asyncio.timeout_at(deadline):
                    await asyncio.gather(*workers)
            except BaseException as error:
                worker_error = error
            interruptions = await drain_tasks_after_cancellation(workers, cancel=worker_error is not None)
            task_errors = tuple(
                task_error for task in workers if not task.cancelled() and (task_error := task.exception()) is not None
            )
            self._order_results(urls)
            if isinstance(worker_error, asyncio.CancelledError):
                raise worker_error
            if interruptions:
                raise interruptions[0]
            if worker_error is not None:
                raise worker_error
            if task_errors:
                raise task_errors[0]

            if (
                self.stop_reason is None
                and not self.request_error_count
                and self._catchall_baseline is not None
                and self.catchall_filtered_count > 0
                and not self.found_endpoints
            ):
                self.stop_reason = 'wildcard-indistinguishable'

            self.logger.info(f'API endpoint scan completed. Found {len(self.found_endpoints)} endpoints.')

        except asyncio.CancelledError as error:
            self.stop_reason = 'cancelled'
            self.scan_error_type = 'CancelledError'
            cancellation = error
        except TimeoutError:
            self.stop_reason = 'runtime-limit'
        except ResponseStreamError as e:
            self.scan_error_type = type(e).__name__
            self.stop_reason = e.reason
            self.logger.error(f'Error in API endpoint scan: {e!s}', exc_info=True)
        except Exception as e:
            self.scan_error_type = type(e).__name__
            self.stop_reason = 'scan-error'
            self.logger.error(f'Error in API endpoint scan: {e!s}', exc_info=True)
        finally:
            self._session = None
            if session is not None or connector is not None:

                async def close_transport() -> None:
                    if session is not None:
                        await session.close()
                    elif connector is not None:
                        await connector.close()

                close_task = asyncio.create_task(close_transport(), name='api-endpoint-session-close')
                interruptions = await drain_tasks_after_cancellation((close_task,), cancel=False)
                if cancellation is None:
                    cleanup_error: BaseException | None = interruptions[0] if interruptions else None
                    if cleanup_error is None and not close_task.cancelled():
                        cleanup_error = close_task.exception()
                    if isinstance(cleanup_error, asyncio.CancelledError):
                        self.stop_reason = 'cancelled'
                        self.scan_error_type = 'CancelledError'
                        cancellation = cleanup_error
                    elif cleanup_error is not None:
                        close_error = cleanup_error
        if cancellation is not None:
            raise cancellation
        if close_error is not None:
            raise close_error

    def _order_results(self, urls: list[str]) -> None:
        self.found_endpoints = {url: self.found_endpoints[url] for url in urls if url in self.found_endpoints}
        self.results = list(self.found_endpoints.values())
        for collection_name in ('interesting_endpoints', 'auth_required', 'rate_limits', 'tech_stack', 'schema_detected'):
            collection = getattr(self, collection_name)
            setattr(self, collection_name, {url: collection[url] for url in urls if url in collection})

    def _claim_request(self) -> bool:
        if self.request_limit is not None and self.request_count >= self.request_limit:
            self.stop_reason = 'request-limit'
            return False
        self.request_count += 1
        return True

    @classmethod
    def _retry_delay(cls, headers: dict[str, str], attempt: int) -> float:
        retry_after = next((value for name, value in headers.items() if name.casefold() == 'retry-after'), '')
        delay: float | None = None
        if retry_after.strip().isdigit():
            delay = float(retry_after)
        elif retry_after:
            try:
                retry_at = parsedate_to_datetime(retry_after)
                if retry_at.tzinfo is None:
                    retry_at = retry_at.replace(tzinfo=UTC)
                delay = max(0.0, (retry_at - datetime.now(UTC)).total_seconds())
            except TypeError, ValueError, OverflowError:
                pass
        if delay is None:
            delay = cls.DEFAULT_RETRY_DELAY_SECONDS * 2**attempt
        jitter = random.uniform(0, cls.MAX_RETRY_JITTER_SECONDS)
        return min(delay + jitter, cls.MAX_RETRY_DELAY_SECONDS)

    async def _detect_schema(self, path: str = '') -> str:
        """Use HTTPS when available, otherwise fall back to HTTP."""
        https_url = f'https://{self.word}{path}'
        if self._session is None:
            raise RuntimeError('API endpoint session is not initialized')
        try:
            async with self._session.get(
                https_url,
                ssl=self._ssl_policy,
                allow_redirects=False,
            ):
                return 'https'
        except (aiohttp.ClientConnectionError, TimeoutError) as error:
            self.logger.error(f"Failed to connect to HTTPS URL '{https_url}': {error}")
            return 'http'

    def _load_wordlist(self) -> list[str]:
        """Load and filter endpoint paths from the wordlist.

        Decode the whole file as UTF-8 first, ignoring a leading byte order
        mark. Use the system locale only if UTF-8 decoding fails, even when
        Python runs in UTF-8 mode.
        """
        try:
            try:
                with open(self.wordlist, encoding='utf-8-sig') as f:
                    raw_lines = f.readlines()
            except UnicodeDecodeError:
                with open(self.wordlist, encoding='locale') as f:
                    raw_lines = f.readlines()

            lines = [line.strip() for line in raw_lines if line.strip() and not line.strip().startswith('#')]

            endpoints = [line if line.startswith('/') else f'/{line}' for line in lines]

            if self.exact_paths:
                return list(dict.fromkeys(endpoints))

            variations = []
            for endpoint in endpoints:
                variations.append(endpoint)
                if endpoint.endswith('/'):
                    variations.append(endpoint[:-1])
                else:
                    variations.append(f'{endpoint}/')

            return list(dict.fromkeys(variations))

        except OSError as e:
            if self.exact_paths:
                raise
            self.logger.error(f'Error loading wordlist {self.wordlist}: {e}')
            return []

    def _new_control_path(self, excluded: set[str]) -> str:
        while True:
            candidate = f'/th-{uuid4().hex}'
            if candidate not in excluded:
                excluded.add(candidate)
                return candidate

    async def _fetch_control_probe(self, url: str, headers: dict[str, str]) -> tuple[FetcherResponse, bool] | None:
        if self.stop_reason in {'request-limit', 'runtime-limit'}:
            return None
        if not self._claim_request():
            return None
        try:
            response, body_truncated = await self._fetch_response(url, 'GET', headers)
        except ResponseStreamError as error:
            if error.reason == 'response-limit' and error.status is not None:
                response = FetcherResponse(body='', status=error.status, headers=error.headers)
                body_truncated = True
            else:
                raise
        except (TimeoutError, aiohttp.ClientError, OSError, TypeError, ValueError, AttributeError) as error:
            self.request_error_count += 1
            self.request_error_types.add(type(error).__name__)
            self.stop_reason = 'request-errors'
            return None
        if self.stop_reason is not None:
            return None
        status = getattr(response, 'status', 0)
        if status == 429:
            self.stop_reason = 'rate-limited'
            return None
        if response is None or status in {0, 503}:
            self.request_error_count += 1
            self.request_error_types.add('HTTP503Error' if status == 503 else 'TransportError')
            self.stop_reason = 'request-errors'
            return None
        if status in _MISSING_ENDPOINT_STATUSES:
            return None
        return response, body_truncated

    async def _probe_catchall_control(self, schema: str, endpoints: list[str]) -> None:
        headers = self._get_headers()
        excluded = set(endpoints)
        first_path = self._new_control_path(excluded)
        first_probe = await self._fetch_control_probe(f'{schema}://{self.word}{first_path}', headers)
        if first_probe is None:
            return
        second_path = self._new_control_path(excluded)
        second_probe = await self._fetch_control_probe(f'{schema}://{self.word}{second_path}', headers)
        if second_probe is None:
            return
        first_response, first_truncated = first_probe
        second_response, second_truncated = second_probe
        first_headers = _extract_response_headers(first_response)
        second_headers = _extract_response_headers(second_response)
        first_location = next((value for name, value in first_headers.items() if name.casefold() == 'location'), '')
        second_location = next((value for name, value in second_headers.items() if name.casefold() == 'location'), '')
        reflects_path = _response_reflects_token(
            _extract_response_bytes(first_response), first_location, first_path
        ) and _response_reflects_token(_extract_response_bytes(second_response), second_location, second_path)
        first_fp, first_body = _build_response_fingerprint(
            first_path,
            first_response,
            body_truncated=first_truncated,
            normalize_reflection=reflects_path,
        )
        second_fp, second_body = _build_response_fingerprint(
            second_path,
            second_response,
            body_truncated=second_truncated,
            normalize_reflection=reflects_path,
        )
        if first_fp == second_fp:
            self._catchall_baseline = _CatchallBaseline(
                fingerprint=first_fp,
                reflects_path=reflects_path,
                match_body_hash=True,
                min_body_size=first_fp.body_size,
                max_body_size=first_fp.body_size,
            )
            self.logger.info(f'Detected catch-all HTTP {first_fp.status} response baseline for {self.word}')
            return
        if (
            first_fp.status == second_fp.status
            and first_fp.content_type == second_fp.content_type
            and first_fp.location == second_fp.location
            and not first_fp.body_truncated
            and not second_fp.body_truncated
        ):
            max_size = max(first_fp.body_size, second_fp.body_size)
            margin = max(64, int(max_size * 0.05))
            if abs(first_fp.body_size - second_fp.body_size) <= margin:
                first_keys = _json_dict_keys(first_body)
                second_keys = _json_dict_keys(second_body)
                if (first_keys is None) != (second_keys is None):
                    return
                if first_keys is not None and first_keys != second_keys:
                    return
                self._catchall_baseline = _CatchallBaseline(
                    fingerprint=first_fp,
                    reflects_path=reflects_path,
                    match_body_hash=False,
                    min_body_size=max(0, min(first_fp.body_size, second_fp.body_size) - margin),
                    max_body_size=max_size + margin,
                    json_keys=first_keys,
                )
                self.logger.info(f'Detected dynamic catch-all HTTP {first_fp.status} response baseline for {self.word}')

    def _matches_catchall(self, url: str, method: str, response: object, *, body_truncated: bool = False) -> bool:
        baseline = self._catchall_baseline
        if baseline is None or method != 'GET':
            return False
        status = getattr(response, 'status', 0)
        if status == 0 or status in _MISSING_ENDPOINT_STATUSES:
            return False
        candidate_fp, candidate_body = _build_response_fingerprint(
            urlparse(url).path,
            response,
            body_truncated=body_truncated,
            normalize_reflection=baseline.reflects_path,
        )
        if baseline.match_body_hash:
            return candidate_fp == baseline.fingerprint
        if (
            candidate_fp.status != baseline.fingerprint.status
            or candidate_fp.content_type != baseline.fingerprint.content_type
            or candidate_fp.location != baseline.fingerprint.location
            or candidate_fp.body_truncated
            or not (baseline.min_body_size <= candidate_fp.body_size <= baseline.max_body_size)
        ):
            return False
        if baseline.json_keys is not None:
            return _json_dict_keys(candidate_body) == baseline.json_keys
        return True

    async def _check_endpoint(self, url: str) -> EndpointResult | None:
        """Request one endpoint and describe it when it exists.

        Args:
            url: The URL to check.

        Returns:
            The endpoint result, or ``None`` if the endpoint was not found.

        """
        methods = ['GET', 'HEAD', 'OPTIONS']
        headers = self._get_headers()

        for method in methods:
            for attempt in range(self.MAX_RETRIES + 1):
                if self.stop_reason in {'request-limit', 'runtime-limit'}:
                    return None
                if not self._claim_request():
                    return None
                try:
                    start_time = asyncio.get_running_loop().time()

                    response, body_truncated = await self._fetch_response(url, method, headers)

                    response_time = asyncio.get_running_loop().time() - start_time

                    if response is None:
                        self.request_error_count += 1
                        self.request_error_types.add('TransportError')
                        break
                    if self._matches_catchall(url, method, response, body_truncated=body_truncated):
                        self.endpoints.add(url)
                        self.methods.add(method)
                        self.status_codes.add(response.status)
                        self.catchall_filtered_count += 1
                        return None
                    result = self._process_response(url, method, response, response_time, body_truncated=body_truncated)
                    if result is None:
                        if response.status in _MISSING_ENDPOINT_STATUSES:
                            return None
                        break
                    if await self._retry_limited_response(response.status, response.headers, attempt):
                        continue
                    return result

                except ResponseStreamError as error:
                    if error.reason == 'response-limit':
                        response_time = asyncio.get_running_loop().time() - start_time
                        if error.status is not None:
                            truncated_response = FetcherResponse(body='', status=error.status, headers=error.headers)
                            if self._matches_catchall(url, method, truncated_response, body_truncated=True):
                                self.endpoints.add(url)
                                self.methods.add(method)
                                self.status_codes.add(error.status)
                                self.catchall_filtered_count += 1
                                return None
                            result = self._process_response(
                                url,
                                method,
                                truncated_response,
                                response_time,
                                body_truncated=True,
                            )
                            if await self._retry_limited_response(error.status, error.headers, attempt):
                                continue
                            if error.status in {429, 503}:
                                return result
                            self.request_error_count += 1
                            self.request_error_types.add('ResponseLimitError')
                            self.stop_reason = 'request-errors'
                            return result
                        self.request_error_count += 1
                        self.request_error_types.add('ResponseLimitError')
                        self.stop_reason = 'request-errors'
                        break
                    self.request_error_count += 1
                    self.request_error_types.add('TransportError')
                    break
                except TimeoutError:
                    self.request_error_count += 1
                    self.request_error_types.add('TimeoutError')
                    self.logger.debug(f'Timeout for {method} {url}')
                    break
                except (aiohttp.ClientError, OSError, TypeError, ValueError, AttributeError) as e:
                    self.request_error_count += 1
                    self.request_error_types.add(type(e).__name__)
                    self.logger.debug(f'Error checking {method} {url}: {e!s}')
                    break

        return None

    async def _fetch_response(self, url: str, method: str, headers: dict[str, str]) -> tuple[FetcherResponse | None, bool]:
        current_url = url
        target_hostname = (urlparse(f'//{self.word}').hostname or '').casefold()
        for redirect_count in range(self.MAX_REDIRECTS + 1):
            body_truncated = False
            response_limit_error: ResponseStreamError | None = None
            try:
                response = await AsyncFetcher.fetch(
                    session=self._session,
                    url=current_url,
                    method=method,
                    headers=headers,
                    proxy=False,
                    verify=self._ssl_policy,
                    follow_redirects=False,
                    request_timeout=self.timeout,
                    include_metadata=True,
                    response_byte_limit=self.response_body_limit,
                )
            except ResponseStreamError as error:
                if error.reason != 'response-limit' or error.status not in {301, 302, 303, 307, 308}:
                    raise
                response = FetcherResponse(body='', status=error.status, headers=error.headers)
                body_truncated = True
                response_limit_error = error
            if response is None or response.status not in {301, 302, 303, 307, 308}:
                return response, body_truncated
            if not self.follow_redirects:
                if response_limit_error is not None:
                    raise response_limit_error
                return response, body_truncated
            location = next((value for name, value in response.headers.items() if name.casefold() == 'location'), '')
            if not location:
                if response_limit_error is not None:
                    raise response_limit_error
                return response, body_truncated
            redirect_url = urljoin(current_url, location)
            parsed_redirect = urlparse(redirect_url)
            if parsed_redirect.scheme not in {'http', 'https'} or (parsed_redirect.hostname or '').casefold() != target_hostname:
                self.request_error_count += 1
                self.request_error_types.add('RedirectScopeError')
                self.stop_reason = 'request-errors'
                return response, body_truncated
            if redirect_count == self.MAX_REDIRECTS:
                self.request_error_count += 1
                self.request_error_types.add('RedirectLimitError')
                self.stop_reason = 'request-errors'
                return response, body_truncated
            if not self._claim_request():
                return response, body_truncated
            current_url = redirect_url
        raise AssertionError('redirect loop exhausted unexpectedly')

    async def _retry_limited_response(self, status: int, headers: dict[str, str], attempt: int) -> bool:
        if status not in {429, 503}:
            return False
        if attempt < self.MAX_RETRIES:
            if self.stop_reason in {'request-limit', 'runtime-limit'}:
                return False
            await asyncio.sleep(self._retry_delay(headers, attempt))
            return True
        if status == 429:
            self.stop_reason = self.stop_reason or 'rate-limited'
        else:
            self.request_error_count += 1
            self.request_error_types.add('HTTP503Error')
            self.stop_reason = 'request-errors'
        return False

    def _get_headers(self) -> dict[str, str]:
        """Build request headers, including operator-supplied additions."""
        headers = {
            'User-Agent': self.user_agent,
            'Accept': 'application/json, text/plain, */*',
            'Accept-Language': 'en-US,en;q=0.9',
        }

        if self.additional_headers:
            headers.update(self.additional_headers)

        return headers

    def _process_response(
        self,
        url: str,
        method: str,
        response: FetcherResponse,
        response_time: float,
        *,
        body_truncated: bool = False,
    ) -> EndpointResult | None:
        """Classify one API endpoint response.

        Returns:
            The endpoint result, or ``None`` if the response is not relevant.

        """
        status = getattr(response, 'status', 0)
        if status == 0:
            self.logger.warning(f'No status code received from response for URL: {url}')
            return None

        self.endpoints.add(url)
        self.methods.add(method)
        self.status_codes.add(status)

        if status in _MISSING_ENDPOINT_STATUSES:
            return None

        try:
            headers = dict(getattr(response, 'headers', {}))
        except (TypeError, ValueError, AttributeError) as e:
            self.logger.error(f'Failed to get headers from response for URL {url}: {e}')
            headers = {}
        response_headers = {name: value for name, value in headers.items() if name.casefold() in _DIAGNOSTIC_RESPONSE_HEADERS}

        try:
            content_value = getattr(response, 'body', getattr(response, 'content', b''))
            content = content_value.encode() if isinstance(content_value, str) else content_value
            if not isinstance(content, bytes):
                content = b''
        except (TypeError, AttributeError) as e:
            self.logger.error(f'Failed to get content from response for URL {url}: {e}')
            content = b''

        content_length = len(content)
        self.response_sizes[url] = content_length

        content_type = next((value for name, value in headers.items() if name.casefold() == 'content-type'), '')

        content_preview = ''
        if content:
            try:
                content_preview = content.decode('utf-8', errors='ignore')[:200]
            except (AttributeError, UnicodeDecodeError) as e:
                self.logger.error(f'Failed to decode content for URL {url}: {e}')

        security_headers = {
            k: v
            for k, v in headers.items()
            if k.lower()
            in [
                'content-security-policy',
                'x-xss-protection',
                'x-content-type-options',
                'strict-transport-security',
                'x-frame-options',
                'referrer-policy',
            ]
        }

        api_version = ''
        if '/v' in url:
            version_match = re.search(r'/v(\d+(?:\.\d+)*)', url)
            if version_match:
                api_version = f'v{version_match.group(1)}'
                self.api_versions.add(api_version)

        rate_limited = status == 429
        rate_limit_headers = {}
        if any(header.lower().startswith('x-rate-limit') or header.lower().startswith('ratelimit') for header in headers):
            rate_limit_headers = {k: v for k, v in headers.items() if 'rate' in k.lower() or 'limit' in k.lower()}

        auth_required = status in [401, 403]

        interesting = (
            status in [200, 201, 202, 204]
            and (content_length > 0 or method == 'GET')
            and ('api' in url.lower() or 'json' in content_type.lower() or 'xml' in content_type.lower())
        )

        schema_url = 'swagger' in url.lower() or 'openapi' in url.lower() or 'api-docs' in url.lower()
        json_data: Any = None
        parameters: list[str] = []
        if content and ('json' in content_type.lower() or schema_url):
            try:
                json_data = json.loads(content)
                if 'json' in content_type.lower():
                    if isinstance(json_data, dict):
                        parameters = [key for key in json_data if isinstance(key, str)]
                    else:
                        self.logger.error(f'JSON response is not a dictionary. Type: {type(json_data).__name__}')
            except json.JSONDecodeError as e:
                self.logger.error(f'Failed to parse JSON from response content: {e}')
            except (TypeError, UnicodeDecodeError) as e:
                self.logger.error(f'Unexpected error while extracting parameters from JSON: {e}')

        tech_stack = []
        for tech, patterns in self.tech_patterns.items():
            content_str = content_preview.lower()
            headers_str = str(headers).lower()

            if (
                any(re.search(pattern, content_str) for pattern in patterns)
                or any(re.search(pattern, headers_str) for pattern in patterns)
                or any(re.search(pattern, url.lower()) for pattern in patterns)
            ):
                tech_stack.append(tech)

        result = EndpointResult(
            url=url,
            status_code=status,
            method=method,
            response_headers=response_headers,
            content_type=content_type,
            content_length=content_length,
            response_time=response_time,
            auth_required=auth_required,
            api_version=api_version,
            rate_limited=rate_limited,
            rate_limit_headers=rate_limit_headers,
            security_headers=security_headers,
            content_preview=content_preview,
            body_truncated=body_truncated,
            interesting=interesting,
            tech_stack=tech_stack,
            parameters=parameters[:20],
        )

        self.found_endpoints[url] = result

        if interesting:
            self.interesting_endpoints[url] = result
        else:
            self.interesting_endpoints.pop(url, None)

        if auth_required:
            self.auth_required[url] = result
        else:
            self.auth_required.pop(url, None)

        if rate_limited or rate_limit_headers:
            self.rate_limits[url] = result
        else:
            self.rate_limits.pop(url, None)

        if tech_stack:
            self.tech_stack[url] = tech_stack
        else:
            self.tech_stack.pop(url, None)

        if schema_url:
            self.schema_detected.pop(url, None)
        if schema_url and content:
            if isinstance(json_data, dict):
                schema_format = 'openapi' if 'openapi' in json_data else 'swagger' if 'swagger' in json_data else ''
                if schema_format:
                    self.schema_detected[url] = json_data
                else:
                    self.logger.warning(f"JSON at {url} loaded successfully but no 'swagger' or 'openapi' key found.")
            elif json_data is not None:
                self.logger.error(f'JSON at {url} is not a dictionary. Type: {type(json_data).__name__}')

        return result

    def get_results_summary(self) -> dict[str, Any]:
        """Summarize the scan results.

        Returns:
            Counts and selected scan metadata.

        """
        return {
            'target': self.word,
            'total_endpoints_checked': len(self.endpoints),
            'found_endpoints': len(self.found_endpoints),
            'interesting_endpoints': len(self.interesting_endpoints),
            'auth_required_endpoints': len(self.auth_required),
            'rate_limited_endpoints': len(self.rate_limits),
            'api_versions': sorted(self.api_versions),
            'status_codes': sorted(self.status_codes),
            'methods': sorted(self.methods),
            'tech_stack_summary': self._get_tech_stack_summary(),
            'schema_detected': len(self.schema_detected) > 0,
        }

    def _get_tech_stack_summary(self) -> dict[str, int]:
        """Summarize detected technologies."""
        summary: dict[str, int] = {}
        for _url, techs in self.tech_stack.items():
            for tech in techs:
                summary[tech] = summary.get(tech, 0) + 1
        return summary

    def get_detailed_results(self) -> list[dict[str, Any]]:
        """Return the result record for every endpoint.

        Returns:
            Endpoint result dictionaries.

        """
        return [result.to_dict() for result in self.found_endpoints.values()]

    def get_hostnames(self) -> set[str]:
        """Get the set of hostnames found."""
        return self.hosts

    def get_endpoints(self) -> set[str]:
        """Get the set of all endpoints checked."""
        return self.endpoints

    def get_found_endpoints(self) -> dict[str, EndpointResult]:
        """Return endpoints that were found and accessible."""
        return self.found_endpoints

    def get_interesting_endpoints(self) -> dict[str, EndpointResult]:
        """Return endpoints classified as interesting."""
        return self.interesting_endpoints

    def get_auth_required(self) -> dict[str, EndpointResult]:
        """Return endpoints that require authentication."""
        return self.auth_required

    def get_api_versions(self) -> set[str]:
        """Get the set of detected API versions."""
        return self.api_versions

    def get_rate_limits(self) -> dict[str, EndpointResult]:
        """Get rate limit information for endpoints with detailed results."""
        return self.rate_limits

    def get_methods(self) -> set[str]:
        """Get the set of HTTP methods used."""
        return self.methods

    def get_status_codes(self) -> set[int]:
        """Get the set of HTTP status codes encountered."""
        return self.status_codes

    def get_response_sizes(self) -> dict[str, int]:
        """Get the response sizes for each endpoint."""
        return self.response_sizes

    def get_tech_stack(self) -> dict[str, list[str]]:
        """Get detected technology stack for endpoints."""
        return self.tech_stack

    def get_schema_detected(self) -> dict[str, dict[str, Any]]:
        """Get detected API schemas (Swagger/OpenAPI)."""
        return self.schema_detected
