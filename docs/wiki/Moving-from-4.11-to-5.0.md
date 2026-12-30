# Moving from 4.11 to 5.0

Version 5.0.0 is released and contains breaking changes. This guide compares the [4.11.1 tag](https://github.com/laramies/theHarvester/tree/4.11.1) with 5.0.0 so you can update existing commands, configuration, and REST automation when you upgrade. The [changelog](https://github.com/laramies/theHarvester/blob/master/CHANGELOG.md) lists every change in the release.

## Update the runtime first

Version 5.0 requires Python 3.14. A source checkout uses `uv` for the environment and commands:

```console
uv sync
uv run theHarvester --help
```

See [Installation](Installation) for platform steps and browser dependencies.

## Replace the REST launcher

Replace `uv run restfulHarvest` with `uv run harvestview` in service definitions and startup scripts. The installed `restfulHarvest` command and `python -m theHarvester.restfulHarvest` module are gone. For a module invocation, use `uv run python -m theHarvester.harvestview`.

```bash
export THEHARVESTER_API_KEY="$(openssl rand -hex 32)"
uv run harvestview --host 127.0.0.1 --port 5000
```

Configure the same operator key in the service and its clients. Every `/api/v1/*` request requires `X-API-Key`; provider credentials belong in server-side configuration, not the request body. See [Configuration and API Keys](Configuration-and-API-Keys).

`--host`, `--port`, `--log-level`, and `--reload` remain launcher options. Remove `--rate-limit` and `API_RATE_LIMIT`: the built-in request limiter has no replacement in HarvestView. If your deployment relied on it, enforce request limits outside the application. The default address remains `127.0.0.1:5000`; `/` now opens HarvestView, and `/docs`, `/redoc`, and `/openapi.json` describe the current API.

## Migrate REST requests and response parsing

The unversioned enumeration routes and `/additional/*` provider routes from 4.11.1 are removed. Use these replacements:

| Released 4.11.1 request | Current replacement |
| --- | --- |
| `GET /sources` | `GET /api/v1/sources`; source entries are objects, so read `.sources[].name` instead of `.sources[]`. Entries also describe capabilities, activity, and credentials. |
| `GET /query?domain=example.test&source=crtsh` | `POST /api/v1/runs` with `{"target":"example.test","sources":["crtsh"]}`. |
| `GET /dnsbrute?domain=example.test` | `POST /api/v1/runs` with `{"target":"example.test","sources":[],"dns_brute":true}`. This enables P1 DNS interaction. |
| `POST /additional/breaches` | Submit a run with `"sources":["haveibeenpwned"]`. For verified-domain email data, review `hibpverified` and its separate credential requirements. |
| `POST /additional/leaks` | Submit a run with `"sources":["leaklookup"]`. |
| `POST /additional/security-score` | `"sources":["securityscorecard"]` returns hostname/IP evidence. The old score, grades, issues, and recommendations payload has no current API equivalent. |
| `POST /additional/tech-stack` | Use `"sources":["builtwith"]`. Replace the grouped `tech_stack` parser with `.results[]` types `framework`, `language`, `server`, `cms`, and `analytics`; `interesting_urls` becomes `url`, alongside `hostname` findings. |
| `POST /additional/all` | No exact replacement. Select `haveibeenpwned`, `leaklookup`, `securityscorecard`, and `builtwith` for their current findings. The old route also resolved hosts and queried Shodan; review the separate `dns_resolve` and `shodan` actions if needed. Their results do not reproduce `shodan_data`. `"sources":["all"]` selects all P0 sources, a much broader request. |

For every provider replacement, include `target` and consume the current source's normalized findings. The old `{status, data}` provider response and its provider-specific fields are not preserved.

Move query parameters into the JSON body. Rename `domain` to `target` and `source` to the `sources` array. `limit`, `start`, `proxies`, `shodan`, `dns_brute`, `dns_lookup`, and `api_scan` keep their names. Other request changes are:

| Released request field | Current request field or action |
| --- | --- |
| `dns_server` or a resolver string in `dns_resolve` | `dns_resolvers`, an array of literal resolver IPs. `dns_resolve` is now a Boolean that enables hostname resolution. Server-side file paths are not accepted as resolver values. |
| `take_over` | `takeover`, a Boolean. |
| `wordlist` | `api_scan_paths`, an array of endpoint paths such as `["/api", "/health"]`; enable `api_scan` to use it. The API does not read a client-supplied wordlist file. |
| `filename` | Download `GET /api/v1/runs/{run_id}/export` and choose the local output filename. |
| `api_keys` in `/additional/*` bodies | Configure provider keys on the server; authenticate the request with the operator's `X-API-Key`. |

Unknown body fields are rejected. Use the [REST API guide](Rest-API) and the running service's OpenAPI document for exact request and response schemas.

For example, this replaces a `/query` call. `example.test` is a reserved placeholder; substitute an authorized target before executing. The local POST queues a run that contacts `crtsh`.

```bash
run_id="$(curl --fail-with-body -sS http://127.0.0.1:5000/api/v1/runs \
  -H "X-API-Key: $THEHARVESTER_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"target":"example.test","sources":["crtsh"],"limit":100}' \
  | jq -er '.run_id')"

curl --fail-with-body -sS "http://127.0.0.1:5000/api/v1/runs/$run_id" \
  -H "X-API-Key: $THEHARVESTER_API_KEY" \
  | jq '{status, evidence_status, results, source_executions}'
```

A successful POST returns HTTP 201 and a durable `run_id`, not completed findings. Poll the run's GET endpoint until `status` is `completed`, `failed`, or `cancelled`; `queued`, `running`, and `cancelling` are intermediate states. Read `evidence_status` and producer outcomes separately: a terminal run may retain partial evidence.

Replace old grouped response parsing such as `.hosts[]`, `.ips[]`, and `.emails[]` with normalized `.results[]` records. After the run is terminal, extract hostnames and download JSONL like this:

```bash
curl --fail-with-body -sS "http://127.0.0.1:5000/api/v1/runs/$run_id" \
  -H "X-API-Key: $THEHARVESTER_API_KEY" \
  | jq -r '.results[] | select(.type == "hostname") | .value'

curl --fail-with-body -sS "http://127.0.0.1:5000/api/v1/runs/$run_id/export" \
  -H "X-API-Key: $THEHARVESTER_API_KEY" \
  -o report.jsonl
```

Use result types `ip`, `email`, `asn`, `url`, or `person` for the corresponding records. Old social/provider-specific arrays have no guaranteed one-to-one replacement; consult each source's capabilities and the [result format](Results-and-Local-Data).

## Update CLI options and source selections

`-e` / `--dns-server` is removed. It was unused in 4.11.1. Use `--dns-resolvers IPS_OR_FILE` to select resolvers for enabled DNS actions without also enabling hostname resolution. Pass comma-separated literal IPs or a text file with one IP per line. `-r` / `--dns-resolve [IPS_OR_FILE]` still enables hostname resolution and can select resolvers; do not supply resolver values through both options.

This replacement for `-e` selects a resolver for DNS brute force. Both the target and resolver below are reserved placeholders; substitute your authorized domain and resolver before running this P1 command:

```console
uv run theHarvester -d example.test --dns-brute --dns-resolvers 192.0.2.53
```

Update explicit `-b` / `--source` lists and REST `sources` arrays against the [current source catalog](https://github.com/laramies/theHarvester/blob/dev/README.md#discovery-sources), also available through authenticated `GET /api/v1/sources`:

| Released identifier | Migration |
| --- | --- |
| `chaos` | Use `projectdiscovery`, the same dataset and credential. `chaos` is no longer an alias. |
| `zoomeyeapi` | Use the supported `zoomeye` source; the old identifier had no working dispatch. |
| `bitbucket` | Removed from domain discovery with no equivalent provider. Choose an appropriate current source, or use Bitbucket separately with an explicit workspace/repository scope. |
| `threatcrowd` | Removed. `otx` is a supported alternative with its own data and behavior, not an alias or identical dataset. |
| `venacus` | Removed with no direct replacement; choose current providers by the capabilities your workflow needs. |
| `linkedin`, `linkedin_links`, `netcraft`, `omnisint`, `sublist3r` | Removed legacy identifiers with no direct replacement. Select supported sources by capability; old names are not compatibility aliases. |

For example, change `-b chaos` to `-b projectdiscovery`, or `"sources":["chaos"]` to `"sources":["projectdiscovery"]`. Case-insensitive spellings of retained names still work; the catalog preserves canonical names such as `securityTrails` and `shodanInternetDB` in results.

Review `-b all` before reuse. In 4.11.1 it ran every supported source. It now selects every P0 source and excludes P1 and P2 sources, so `criminalip` (P2) and `pentesttools`, `shodan`, `shodanInternetDB`, and `subdomainfinderc99` (P1) no longer run under `all`. Name them explicitly, only when their activity is authorized.

Version 5.0 adds capability selectors: `subdomains`, `emails`, `ips`, `asns`, `urls`, `people`, and `breaches`. Like `all`, they select P0 sources only. A P1 or P2 source with a matching capability still runs only when you name it, for example `-b subdomains,shodan`. Selectors choose sources and retain all result types those sources return. For a fixed provider set, enumerate its names.

### Check report file names

`-f NAME` now strips only a trailing `.xml`, `.json`, or `.jsonl` extension (case-insensitive) and keeps other dots. In 4.11.1, `-f example.com` wrote `example.json` and `example.xml`; it now writes `example.com.json`, `example.com.jsonl`, and `example.com.xml`. To keep the old names, pass `-f example`. Reports written earlier are not renamed.

### Save wordlists as UTF-8

The `-w` / `--wordlist` endpoint list for `--api-scan` is now read as UTF-8 first. The system encoding is used only if UTF-8 decoding fails. If an older wordlist contains non-ASCII paths, open it in its original encoding and save it as UTF-8 so those paths are preserved.

### Review proxy behavior

`-p` / `--proxies` applies to supported HTTP(S) provider and target requests. If no proxy is configured, the run fails immediately with `proxy-unavailable` instead of sending direct requests. DNS queries are not proxied: they use the selected recursive resolvers and can run alongside proxied HTTP(S) requests, so the resolver and local network can observe them. Virtual host discovery uses direct transport and rejects `--proxies`. See [Configuration and API Keys](Configuration-and-API-Keys#proxies).

## Update api-keys.yaml and provider credentials

theHarvester reads `api-keys.yaml` from the first of `~/.theHarvester/`, `/etc/theHarvester/`, and `/usr/local/etc/theHarvester/` that contains it. The bundled 5.0 template is copied to `~/.theHarvester/` only when none exists, so an upgraded installation keeps reading the 4.11 file. Compare your file with the [5.0 template](https://github.com/laramies/theHarvester/blob/master/theHarvester/data/api-keys.yaml) and apply these changes:

| 4.11.1 setting | 5.0 setting |
| --- | --- |
| `censys.id` and `censys.secret` | `censys.token`, a Censys Platform Personal Access Token, and optional `censys.organization_id`. Censys discovery now uses the Platform API. The old fields are ignored, so Censys is skipped as missing a key until you add a token. |
| `haveibeenpwned.key` | The `haveibeenpwned` source now queries the public breach catalogue without a key. Move a paid HIBP API key to `hibpverified.key` for the separate `hibpverified` source, which returns verified-domain account emails and breach names for a domain verified in that HIBP account. |
| `bitbucket.key` | Remove it. The Bitbucket source was removed. |
| `venacus.key` | Remove it. The Venacus source was removed. |

`pentestTools.key` keeps its name, but Pentest-Tools discovery now uses API v2 and sends the key as a Bearer token. Confirm that your key is accepted by the Pentest-Tools API v2.

The template also adds blocks for sources new in 5.0, including `darkeye`, `dnsdb`, `jsmon`, `otilabs`, `outcrawl`, `profundis`, `routeviews`, `searchapi`, `serply`, `specstream`, and `whoisfreaks`. Copy the blocks you need. The `otilabs.key` setting accepts an OTI Labs key (`oti_...`), sent directly to OTI Labs, or a RapidAPI key, sent through the RapidAPI gateway.

Save configuration files as UTF-8. If decoding as UTF-8 fails, the reader falls back to the system encoding. See [Configuration and API Keys](Configuration-and-API-Keys) for every provider's settings.

## Update direct Python PTR calls

Python callers using `theHarvester.discovery.dnssearch.reverse_all_ips_in_range` must switch to `reverse_ip_ranges`. Pass the range in a tuple:

```python
result = await dnssearch.reverse_ip_ranges((iprange,), callback, nameservers)
```

The callback and optional resolver arguments keep their meaning. The replacement returns a `ReverseDNSResult` with `request_count`, `completed_count`, and `stop_reason`; callers that previously ignored the return value may continue to do so. Request and runtime bounds can stop collection before every address is queried, so inspect `stop_reason` when completeness matters. This remains P1 DNS interaction and requires an explicitly authorized range.

## Use the right result format

For new automation, use JSONL for one finalized run or SQLite for several runs.

- JSONL starts with a summary record, followed by normalized findings. It retains terminal evidence status, source and action outcomes, provenance, and supported structured observations.
- SQLite is the local multi-run store and the portable bulk import and export format. The original local database and a portable export serve different purposes: portable exports contain finalized run evidence, but omit queue, cancellation, worker, and legacy-observation state.
- JSON and XML remain available as grouped compatibility reports, but they do not contain the full evidence model.

JSONL findings use the canonical result types `hostname`, `ip`, and `url`. Use each finding's `sources` and `actions` fields for attribution.

```console
jq -r 'select(.type == "hostname") | .value' report.jsonl
jq -r 'select(.type == "ip") | .value' report.jsonl
jq -r 'select(.type == "url") | .value' report.jsonl
```

Read [Results and Local Data](Results-and-Local-Data) for the complete evidence and portability contract.

### Preserve 4.11 SQLite history before upgrading

Before starting 5.0 against an existing 4.11 database, make a separate backup of the **original local** `~/.local/share/theHarvester/stash.sqlite` (or your configured database path). Stop processes writing to it and use SQLite's backup facility to make a consistent copy; check that the backup opens before upgrading. Keep this backup under your normal sensitive-data retention policy. A 5.0 portable database export is not a backup of all local history.

During normal database initialization, 5.0 retains the released five-column `results` rows (`domain`, `resource`, `type`, `find_date`, `source`) in the local `legacy_observations` table. Some legacy type names are normalized during migration. These rows lack the run ID, time window, producer outcomes, and complete source/action provenance required for finalized evidence records, so initialization does not invent runs or convert their `domain` values into saved-run targets. An upgraded database containing only these rows can therefore show no targets in `harvest-report targets`; that does **not** mean the rows were lost. Contributions and hostname comparisons likewise operate on finalized runs, not legacy observations.

To inspect retained rows, use a read-only SQLite client against the **local database**. For example, if the `sqlite3` command is installed:

```bash
sqlite3 -readonly "$HOME/.local/share/theHarvester/stash.sqlite" \
  'SELECT domain, resource, kind, discovered_on, source FROM legacy_observations;'
```

Keep any extracted data private. There is no built-in conversion of these runless rows into finalized runs or JSONL: the missing run context cannot be recovered from those columns alone. JSONL run export and portable SQLite export do not include them; retain the original database or its backup if you need this history. See [Results and Local Data](Results-and-Local-Data#legacy-411-observations) for the storage and export boundary.

## Report on saved runs

Use `harvest-report` to list targets, summarize source contributions, or compare hostnames:

```console
harvest-report targets
harvest-report contributions --target example.test
harvest-report hostname-changes --target example.test
```

Contribution reports are target-scoped by default. A database with several targets requires `--target`, `--run-id`, or an intentional `--all-targets` aggregate. Hostname comparisons use the latest earlier run with the same canonical target and exact source list.

These reports use finalized runs. If `targets` is empty immediately after upgrading a 4.11 database, check the retained local legacy rows as described [above](Moving-from-4.11-to-5.0#preserve-411-sqlite-history-before-upgrading) before assuming the database has no history.

The comparison labels describe saved evidence:

- `newly_reported`
- `still_reported`
- `no_longer_reported`
- `uncertain`

`no_longer_reported` does not prove that a hostname disappeared or stopped resolving. `uncertain` means a relevant source did not complete reliably on the side where the hostname was absent.

## Choose CLI, API, or HarvestView

The CLI, authenticated REST API, and HarvestView use the same normalized terminal evidence.

- Use the CLI for one finite run and shell automation.
- Use the [REST API](Rest-API) for durable local run records, imports, exports, cancellation, and schedules.
- Use HarvestView to submit and review those same runs in a local browser.

HarvestView uses the same engine as the CLI. A schedule submits finite runs for explicit targets, and its control state stays separate from portable evidence.

## Review network activity before running

Version 5.0 labels activities by observable network behavior:

- P0 queries an existing provider or dataset.
- P1 performs DNS interaction about an authorized name or address.
- P2 contacts a target endpoint or causes equivalent direct interaction.

These labels do not express importance or confidence. Check [Responsible Use and Scope](Responsible-Use-and-Scope) and confirm the target and selected activities before submitting a run.

## Migration checklist

- Install Python 3.14 and refresh the `uv` environment.
- Replace `restfulHarvest` with `harvestview`, configure the operator key, and remove obsolete rate-limit settings.
- Replace legacy REST routes and fields, then poll runs and parse normalized results.
- Replace `-e` / `--dns-server` and removed source names; review what `all` and capability selectors select, and name P1 and P2 sources explicitly.
- Update scripts that read `-f` report names containing dots, save `-w` wordlists as UTF-8, and review `--proxies` behavior.
- Compare your existing `api-keys.yaml` with the 5.0 template; move Censys to a Personal Access Token and a paid HIBP key to `hibpverified`.
- Move new automation to JSONL, SQLite, or the authenticated API.
- Back up the original 4.11 SQLite database before opening it with 5.0; keep that copy for legacy observations excluded from portable exports.
- Use `hostname`, `ip`, and `url` to filter JSONL findings.
- Use `harvest-report` for saved-run contributions and hostname comparisons.
- Treat hostname differences as saved evidence, not current network truth.
- Recheck P0, P1, and P2 activity before running an existing workflow.
