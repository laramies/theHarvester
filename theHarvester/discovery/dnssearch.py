"""DNS brute-force and reverse-lookup helpers."""

import asyncio
import logging
import math
import re
import sys
from collections import Counter
from dataclasses import dataclass
from ipaddress import IPv4Network
from itertools import chain, islice
from typing import TYPE_CHECKING
from uuid import uuid4

from aiodns import DNSResolver

from theHarvester.lib import hostchecker
from theHarvester.lib.cancellation import drain_tasks_after_cancellation
from theHarvester.lib.core import DATA_DIR
from theHarvester.lib.hostnames import normalize_scoped_hostname

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

logger = logging.getLogger(__name__)


DNS_NAMES = DATA_DIR / 'wordlists' / 'dns-names.txt'


class DnsForce:
    def __init__(self, domain, dnsserver, verbose: bool = False) -> None:
        self.domain = domain
        self.subdo = False
        self.verbose = verbose
        self.records: dict[str, hostchecker.HostDnsRecords] = {}
        self.completed_count = 0
        self.stop_reason: str | None = None
        self.query_error_count = 0
        self.query_error_types: set[str] = set()
        self.dnsserver = dnsserver
        with DNS_NAMES.open('r', encoding='utf-8') as file:
            self.list = file.readlines()
        self.list = [f'{word.strip()}.{self.domain}' for word in self.list]

    async def run(self):
        logger.info(f'Starting DNS brute forcing with {len(self.list)} words')
        # Random control names detect wildcard DNS: a name nobody created
        # should not resolve. Candidates whose records are identical to the
        # controls' are wildcard-indistinguishable, not found hosts.
        controls = [f'th-{uuid4().hex}.{self.domain}' for _ in range(3)]
        checker = hostchecker.Checker(
            [*self.list, *controls],
            nameservers=self.dnsserver,
            concurrency=50,
            request_limit=None,
            runtime_seconds=None,
        )
        resolved_pair, hosts, ips = await checker.check()
        self.records = {host: records for host, records in checker.records.items() if host not in controls}
        control_signatures = Counter(checker.records[control] for control in controls if control in checker.records)
        wildcard_signatures = {signature for signature, count in control_signatures.items() if count >= 2}
        if wildcard_signatures:
            hosts = [host for host in hosts if host not in controls and self.records.get(host) not in wildcard_signatures]
            self.records = {host: records for host, records in self.records.items() if host in hosts}
            resolved_pair = [pair for pair in resolved_pair if pair.split(':', 1)[0] in hosts]
            logger.info('Wildcard DNS detected; dropped candidates indistinguishable from control names')
        else:
            hosts = [host for host in hosts if host not in controls]
            resolved_pair = [pair for pair in resolved_pair if pair.split(':', 1)[0] not in controls]
            self.records = {host: records for host, records in self.records.items() if host in hosts}
        # IPs must come only from kept candidate records, never from
        # control-only validation answers.
        ips = sorted({address for records in self.records.values() for address in records.addresses})
        completed = getattr(checker, 'completed_count', len(self.list) + len(controls))
        self.completed_count = min(len(self.list), max(0, completed - len(controls)))
        self.stop_reason = getattr(checker, 'stop_reason', None)
        self.query_error_count = getattr(checker, 'query_error_count', 0)
        self.query_error_types = set(getattr(checker, 'query_error_types', set()))
        return resolved_pair, hosts, ips


IP_REGEX = r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
PORT_REGEX = r'\d{1,5}'
NETMASK_REGEX: str = r'\d{1,2}|' + IP_REGEX
NETWORK_REGEX: str = rf'\b({IP_REGEX})(?:\:({PORT_REGEX}))?(?:\/({NETMASK_REGEX}))?\b'


def serialize_ip_range(ip: str, netmask: str = '24') -> str:
    """Normalize the first IPv4 address in a string as a CIDR range.

    Parameters
    ----------
    ip: str
        Text containing an IPv4 address. Ports and embedded netmasks are ignored.
    netmask: str
        Netmask to apply. The default is ``24``.

    Returns
    -------
    str
        A range such as ``192.168.0.0/24``, or an empty string for invalid input.

    """
    ip_matches = re.search(NETWORK_REGEX, ip, re.IGNORECASE)
    if ip_matches and ip_matches.groups():
        matched_ip = ip_matches.group(1)
        matched_netmask = netmask or ip_matches.group(3)
        if matched_ip and matched_netmask:
            return str(IPv4Network(f'{matched_ip}/{matched_netmask}', strict=False))
        if matched_ip:
            return str(IPv4Network(f'{matched_ip}/24', strict=False))

    return ''


def iter_ips_in_network_range(iprange: str) -> Iterator[str]:
    """Yield usable addresses from a network without materializing the range."""
    try:
        network = IPv4Network(iprange, strict=False)
    except Exception:
        return
    for address in network.hosts():
        yield address.exploded


async def reverse_single_ip(ip: str, resolver: DNSResolver, error_types: set[str] | None = None) -> str:
    """Return the PTR hostname for an IP address, or an empty string.

    Parameters
    ----------
    ip: str
        IP address to resolve.
    resolver: DNSResolver
        Resolver to query.

    Returns
    -------
    str
        The resolved hostname, or an empty string when resolution fails.

    """
    try:
        host = await resolver.gethostbyaddr(ip)
        return host.name if host else ''
    except Exception as error:
        if error_types is not None and not hostchecker.is_expected_dns_absence(error):
            error_types.add(type(error).__name__)
        return ''


@dataclass(frozen=True, slots=True)
class ReverseDNSResult:
    request_count: int
    completed_count: int
    stop_reason: str | None = None


async def reverse_ip_ranges(
    ipranges: tuple[str, ...],
    callback: Callable[[str], None],
    nameservers: list[str] | None = None,
    error_types: set[str] | None = None,
    *,
    concurrency: int = hostchecker.DEFAULT_DNS_CONCURRENCY,
    request_limit: int | None = hostchecker.DEFAULT_DNS_REQUEST_LIMIT,
    runtime_seconds: float | None = hostchecker.DEFAULT_DNS_RUNTIME_SECONDS,
) -> ReverseDNSResult:
    """Reverse unique addresses from all ranges through one bounded job set."""
    if isinstance(concurrency, bool) or not isinstance(concurrency, int) or concurrency <= 0:
        raise ValueError('reverse DNS concurrency must be a positive integer')
    if request_limit is not None and (
        isinstance(request_limit, bool) or not isinstance(request_limit, int) or request_limit <= 0
    ):
        raise ValueError('reverse DNS request limit must be a positive integer')
    if runtime_seconds is not None and (
        isinstance(runtime_seconds, bool)
        or not isinstance(runtime_seconds, (int, float))
        or not math.isfinite(runtime_seconds)
        or runtime_seconds <= 0
    ):
        raise ValueError('reverse DNS runtime must be a positive finite number')
    seen_addresses: set[str] = set()

    def addresses() -> Iterator[str]:
        for iprange in ipranges:
            for address in iter_ips_in_network_range(iprange):
                if address not in seen_addresses:
                    seen_addresses.add(address)
                    yield address

    remaining_jobs = addresses()
    initial_job_limit = concurrency if request_limit is None else min(concurrency, request_limit + 1)
    initial_jobs = tuple(islice(remaining_jobs, initial_job_limit))
    if not initial_jobs:
        return ReverseDNSResult(0, 0)
    jobs = iter(chain(initial_jobs, remaining_jobs))
    worker_count = min(concurrency, len(initial_jobs), request_limit or concurrency)

    resolver = DNSResolver(loop=asyncio.get_running_loop(), timeout=8, nameservers=nameservers)
    tasks: list[asyncio.Task[None]] = []
    request_count = 0
    completed_count = 0
    stop_reason: str | None = None
    capacity_checked = False
    primary_cancellation: asyncio.CancelledError | None = None

    def next_address() -> str | None:
        nonlocal capacity_checked, request_count, stop_reason
        if request_limit is not None and request_count >= request_limit:
            if not capacity_checked:
                capacity_checked = True
                try:
                    next(jobs)
                except StopIteration:
                    pass
                else:
                    stop_reason = 'query-limit'
            return None
        try:
            address = next(jobs)
        except StopIteration:
            return None
        request_count += 1
        return address

    async def worker() -> None:
        nonlocal completed_count, primary_cancellation
        try:
            while (address := next_address()) is not None:
                log_query(address)
                host = await reverse_single_ip(address, resolver, error_types)
                callback(host)
                log_result(host)
                completed_count += 1
        except asyncio.CancelledError as error:
            if primary_cancellation is None:
                primary_cancellation = error
            current_task = asyncio.current_task()
            for task in tasks:
                if task is not current_task and not task.done():
                    task.cancel()
            raise

    phase_error: BaseException | None = None
    try:
        try:

            async def run_workers() -> None:
                async with asyncio.TaskGroup() as group:
                    for index in range(worker_count):
                        tasks.append(group.create_task(worker(), name=f'reverse-dns:{index}'))
                if primary_cancellation is not None:
                    raise primary_cancellation

            if runtime_seconds is None:
                await run_workers()
            else:
                async with asyncio.timeout(runtime_seconds):
                    await run_workers()
        except TimeoutError:
            stop_reason = 'runtime-limit'
    except BaseException as error:
        phase_error = error

    cleanup_interruptions: tuple[asyncio.CancelledError, ...] = ()
    close_error: BaseException | None = None
    if close := getattr(resolver, 'close', None):
        close_task = asyncio.create_task(close(), name='reverse-dns-resolver-close')
        cleanup_interruptions = await drain_tasks_after_cancellation((close_task,), cancel=False)
        close_error = (
            asyncio.CancelledError('reverse DNS resolver close cancelled') if close_task.cancelled() else close_task.exception()
        )
    if isinstance(phase_error, asyncio.CancelledError):
        raise phase_error
    if cleanup_interruptions:
        raise cleanup_interruptions[0]
    if phase_error is not None:
        raise phase_error
    if close_error is not None:
        raise close_error
    return ReverseDNSResult(request_count, completed_count, stop_reason)


def log_query(ip: str) -> None:
    """Display the IP address currently being queried."""
    sys.stdout.write(chr(27) + '[2K' + chr(27) + '[G')
    sys.stdout.write('\r' + ip + ' - ')
    sys.stdout.flush()


def log_result(host: str) -> None:
    """Log a hostname returned by reverse DNS."""
    if host:
        logger.info(host)


def generate_postprocessing_callback(target: str, **allhosts: list[str]) -> Callable:
    """Return a callback that appends matching PTR hostnames to each collection."""

    def append_matching_hosts(host: str) -> None:
        if hostname := normalize_scoped_hostname(host, target):
            for __name, __hosts in allhosts.items():
                if hostname not in __hosts:
                    __hosts.append(hostname)

    return append_matching_hosts
