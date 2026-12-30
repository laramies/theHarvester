from dataclasses import dataclass
from enum import Enum, StrEnum, auto
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping


class ActivityClass(StrEnum):
    PASSIVE = 'P0'
    DNS = 'P1'
    DIRECT = 'P2'


ACTION_ACTIVITIES: Final = {
    'dns-brute': ActivityClass.DNS,
    'dns-lookup': ActivityClass.DNS,
    'dns-recursive': ActivityClass.DNS,
    'dns-resolve': ActivityClass.DNS,
    'routeviews': ActivityClass.PASSIVE,
    'shodan': ActivityClass.PASSIVE,
    'api-scan': ActivityClass.DIRECT,
    'screenshot': ActivityClass.DIRECT,
    'takeover': ActivityClass.DIRECT,
    'vhost': ActivityClass.DIRECT,
}
ACTION_REQUEST_FIELDS: Final = {
    **{name: name.replace('-', '_') for name in ACTION_ACTIVITIES},
    'dns-recursive': 'dns_recursive_depth',
}
HOSTNAME_DEPENDENT_ACTION_OPTIONS: Final = {
    'shodan': '--shodan',
    'dns-resolve': '--dns-resolve',
    'dns-lookup': '--dns-lookup',
    'dns-brute': '--dns-brute',
    'dns-recursive': '--dns-recursive-depth',
    'takeover': '--take-over',
    'screenshot': '--screenshot',
    'vhost': '--vhost',
}


def selected_action_names(request: Mapping[str, object]) -> tuple[str, ...]:
    def selected(name: str) -> bool:
        if name == 'vhost':
            return bool(request.get('vhost') or request.get('vhost_endpoint') or request.get('vhost_candidates'))
        value = request.get(ACTION_REQUEST_FIELDS[name])
        return isinstance(value, (int, float)) and value > 0 if name == 'dns-recursive' else bool(value)

    return tuple(name for name in ACTION_ACTIVITIES if selected(name))


def hostname_collection_conflicts(request: Mapping[str, object]) -> tuple[str, ...]:
    """Return selected options that cannot run when hostname collection is disabled."""
    if not request.get('no_hosts'):
        return ()
    selected = set(selected_action_names(request))
    return tuple(option for action, option in HOSTNAME_DEPENDENT_ACTION_OPTIONS.items() if action in selected)


class ResultRoute(Enum):
    """Result types a source can return.

    ``SUBDOMAINS`` contains names found below the target domain. A name can
    appear here even if it does not currently resolve.
    """

    SUBDOMAINS = auto()
    EMAILS = auto()
    IPS = auto()
    ASNS = auto()
    PEOPLE = auto()
    URLS = auto()
    BREACHES = auto()


_ROUTE_CAPABILITIES = {
    ResultRoute.SUBDOMAINS: 'subdomains',
    ResultRoute.EMAILS: 'emails',
    ResultRoute.IPS: 'ips',
    ResultRoute.ASNS: 'asns',
    ResultRoute.PEOPLE: 'people',
    ResultRoute.URLS: 'urls',
    ResultRoute.BREACHES: 'breaches',
}
RESULT_CAPABILITIES = frozenset(_ROUTE_CAPABILITIES.values())


@dataclass(frozen=True)
class SourceSpec:
    name: str
    routes: frozenset[ResultRoute]
    activity: ActivityClass = ActivityClass.PASSIVE
    retains_unresolved_hostnames: bool = False

    @property
    def capabilities(self) -> frozenset[str]:
        return frozenset(_ROUTE_CAPABILITIES[route] for route in self.routes)


def _spec(
    name: str,
    *routes: ResultRoute,
    activity: ActivityClass = ActivityClass.PASSIVE,
    retains_unresolved_hostnames: bool = False,
) -> SourceSpec:
    return SourceSpec(
        name=name,
        routes=frozenset(routes),
        activity=activity,
        retains_unresolved_hostnames=retains_unresolved_hostnames,
    )


_SPECS = (
    _spec('apis-guru', ResultRoute.SUBDOMAINS, ResultRoute.EMAILS, ResultRoute.URLS),
    _spec('arquivo', ResultRoute.SUBDOMAINS),
    _spec('baidu', ResultRoute.SUBDOMAINS, ResultRoute.EMAILS),
    _spec('bevigil', ResultRoute.SUBDOMAINS, ResultRoute.URLS),
    _spec('brave', ResultRoute.SUBDOMAINS, ResultRoute.EMAILS),
    _spec('bufferoverun', ResultRoute.SUBDOMAINS, ResultRoute.IPS),
    _spec('builtwith', ResultRoute.SUBDOMAINS, ResultRoute.URLS),
    _spec('censys', ResultRoute.SUBDOMAINS, ResultRoute.EMAILS),
    _spec('certspotter', ResultRoute.SUBDOMAINS),
    _spec('commoncrawl', ResultRoute.SUBDOMAINS),
    _spec(
        'criminalip',
        ResultRoute.SUBDOMAINS,
        ResultRoute.IPS,
        ResultRoute.ASNS,
        activity=ActivityClass.DIRECT,
    ),
    _spec('crt-name', ResultRoute.SUBDOMAINS),
    _spec('crtsh', ResultRoute.SUBDOMAINS),
    _spec('darkeye', ResultRoute.BREACHES),
    _spec('dehashed', ResultRoute.EMAILS, ResultRoute.IPS),
    _spec('dnsdb', ResultRoute.SUBDOMAINS),
    _spec('dnsdumpster', ResultRoute.SUBDOMAINS, ResultRoute.IPS),
    _spec('duckduckgo', ResultRoute.SUBDOMAINS, ResultRoute.EMAILS),
    _spec('dymo', ResultRoute.SUBDOMAINS),
    _spec('fofa', ResultRoute.SUBDOMAINS, ResultRoute.IPS),
    _spec('fullhunt', ResultRoute.SUBDOMAINS),
    _spec('github-code', ResultRoute.SUBDOMAINS, ResultRoute.EMAILS),
    _spec('gitlab', ResultRoute.SUBDOMAINS, ResultRoute.EMAILS, ResultRoute.URLS),
    _spec(
        'hackertarget',
        ResultRoute.SUBDOMAINS,
        ResultRoute.IPS,
        retains_unresolved_hostnames=True,
    ),
    _spec('haveibeenpwned', ResultRoute.BREACHES),
    _spec('hibpverified', ResultRoute.EMAILS, ResultRoute.BREACHES),
    _spec('hudsonrock', ResultRoute.SUBDOMAINS, ResultRoute.EMAILS, ResultRoute.IPS),
    _spec('hunter', ResultRoute.SUBDOMAINS, ResultRoute.EMAILS),
    _spec('hunterhow', ResultRoute.SUBDOMAINS),
    _spec('intelx', ResultRoute.SUBDOMAINS, ResultRoute.EMAILS, ResultRoute.URLS),
    _spec('jsmon', ResultRoute.SUBDOMAINS),
    _spec('leakix', ResultRoute.SUBDOMAINS),
    _spec('leaklookup', ResultRoute.EMAILS, ResultRoute.BREACHES),
    _spec('mojeek', ResultRoute.SUBDOMAINS, ResultRoute.EMAILS),
    _spec('netlas', ResultRoute.SUBDOMAINS),
    _spec('onyphe', ResultRoute.SUBDOMAINS, ResultRoute.IPS, ResultRoute.ASNS),
    _spec('otilabs', ResultRoute.SUBDOMAINS, ResultRoute.IPS),
    _spec('otx', ResultRoute.SUBDOMAINS, ResultRoute.IPS),
    _spec('outcrawl', ResultRoute.SUBDOMAINS, ResultRoute.EMAILS),
    _spec(
        'pentesttools',
        ResultRoute.SUBDOMAINS,
        ResultRoute.IPS,
        activity=ActivityClass.DNS,
        retains_unresolved_hostnames=True,
    ),
    _spec('profundis', ResultRoute.SUBDOMAINS),
    _spec('projectdiscovery', ResultRoute.SUBDOMAINS),
    _spec(
        'rapiddns',
        ResultRoute.SUBDOMAINS,
        ResultRoute.IPS,
        retains_unresolved_hostnames=True,
    ),
    _spec('robtex', ResultRoute.IPS),
    _spec('rocketreach', ResultRoute.EMAILS, ResultRoute.URLS),
    _spec('scanmalware', ResultRoute.SUBDOMAINS),
    _spec('searchapi', ResultRoute.SUBDOMAINS, ResultRoute.EMAILS),
    _spec('securityTrails', ResultRoute.SUBDOMAINS, ResultRoute.IPS),
    _spec('securityscorecard', ResultRoute.SUBDOMAINS, ResultRoute.IPS),
    _spec('serply', ResultRoute.SUBDOMAINS, ResultRoute.EMAILS),
    _spec('sherlockeye', ResultRoute.SUBDOMAINS, ResultRoute.EMAILS, ResultRoute.IPS),
    _spec('shodan', ResultRoute.SUBDOMAINS, activity=ActivityClass.DNS),
    _spec(
        'shodanInternetDB',
        ResultRoute.SUBDOMAINS,
        ResultRoute.IPS,
        activity=ActivityClass.DNS,
    ),
    _spec('shodanct', ResultRoute.SUBDOMAINS),
    _spec('sourcegraph', ResultRoute.SUBDOMAINS),
    _spec('specstream', ResultRoute.SUBDOMAINS, ResultRoute.EMAILS),
    _spec('subdomainapi', ResultRoute.SUBDOMAINS),
    _spec('subdomaincenter', ResultRoute.SUBDOMAINS),
    _spec('subdomainfinderc99', ResultRoute.SUBDOMAINS, activity=ActivityClass.DNS),
    _spec('thc', ResultRoute.SUBDOMAINS),
    _spec('tomba', ResultRoute.SUBDOMAINS, ResultRoute.EMAILS),
    _spec('urlscan', ResultRoute.SUBDOMAINS, ResultRoute.IPS, ResultRoute.ASNS, ResultRoute.URLS),
    _spec('vantaprism', ResultRoute.SUBDOMAINS, ResultRoute.URLS),
    _spec('virustotal', ResultRoute.SUBDOMAINS),
    _spec('waybackarchive', ResultRoute.SUBDOMAINS),
    _spec('whoisfreaks', ResultRoute.SUBDOMAINS),
    _spec('whoisxml', ResultRoute.SUBDOMAINS),
    _spec(
        'windvane',
        ResultRoute.SUBDOMAINS,
        ResultRoute.EMAILS,
        ResultRoute.IPS,
    ),
    _spec('yahoo', ResultRoute.SUBDOMAINS, ResultRoute.EMAILS),
    _spec(
        'zoomeye',
        ResultRoute.SUBDOMAINS,
        ResultRoute.EMAILS,
        ResultRoute.IPS,
        ResultRoute.ASNS,
        ResultRoute.URLS,
    ),
)

SOURCE_SPECS = {spec.name: spec for spec in _SPECS}
_CASEFOLDED_SOURCE_SPECS = {name.casefold(): spec for name, spec in SOURCE_SPECS.items()}


def get_source_spec(name: str) -> SourceSpec:
    return _CASEFOLDED_SOURCE_SPECS[name.casefold()]


def activity_classes_for_selection(
    source_names: Iterable[str],
    action_names: Iterable[str] = (),
) -> tuple[ActivityClass, ...]:
    selected: set[ActivityClass] = set()
    for name in source_names:
        try:
            selected.add(get_source_spec(name).activity)
        except KeyError:
            continue
    selected.update(ACTION_ACTIVITIES[name] for name in action_names if name in ACTION_ACTIVITIES)
    return tuple(activity for activity in ActivityClass if activity in selected)


def resolve_sources(selection: str | Iterable[str]) -> list[str]:
    """Expand ``all`` and capability selectors into source names.

    ``all`` and capability selectors expand only to P0 passive sources. P1 DNS
    and P2 direct sources run only when selected by name.
    """
    values = (selection,) if isinstance(selection, str) else selection
    tokens = [token for value in values for token in map(str.strip, value.split(',')) if token]
    passive_specs = [spec for spec in SOURCE_SPECS.values() if spec.activity is ActivityClass.PASSIVE]
    selected: set[str] = set()
    for token in tokens:
        selector = token.casefold()
        if selector == 'all':
            selected.update(spec.name for spec in passive_specs)
        elif selector in RESULT_CAPABILITIES:
            selected.update(spec.name for spec in passive_specs if selector in spec.capabilities)
        else:
            spec = _CASEFOLDED_SOURCE_SPECS.get(selector)
            selected.add(spec.name if spec is not None else token)
    return sorted(selected)
