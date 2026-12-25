# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- Kept hosts found with `-c` and `-r` when `-d` has upper-case letters, surrounding whitespace, or a trailing dot, such as `Example.com`, and when `-r` is used with an internationalized domain.

## [5.0.0] - 2026-12-30

### Upgrade notes
Version 5.0.0 contains breaking changes. Read [Moving from 4.11 to 5.0](docs/wiki/Moving-from-4.11-to-5.0.md) before upgrading existing commands, services, configuration, or automation.
- Python 3.14 is now the minimum and only supported runtime.
- The `restfulHarvest` command and `theHarvester.restfulHarvest` module are replaced by `harvestview`, which serves HarvestView and the REST API.
- The unversioned REST routes and `/additional/*` provider routes are replaced by the authenticated `/api/v1` run contract. Every request needs the operator's `X-API-Key`, and a run is submitted and then polled instead of returning findings directly.
- The SlowAPI request limiter, its `--rate-limit` launcher option, and `API_RATE_LIMIT` are removed with no built-in replacement.
- The unused `-e`/`--dns-server` option is removed; use `--dns-resolvers`.
- The source names `bitbucket`, `chaos`, `linkedin`, `linkedin_links`, `netcraft`, `omnisint`, `sublist3r`, `threatcrowd`, `venacus`, and `zoomeyeapi` are removed. Use `projectdiscovery` instead of `chaos` and `zoomeye` instead of `zoomeyeapi`.
- `-b all` now selects only P0 passive sources. The P1 DNS sources (`pentesttools`, `shodan`, `shodanInternetDB`, `subdomainfinderc99`) and the P2 direct source (`criminalip`) run only when named explicitly. The new capability selectors such as `-b subdomains` also select P0 sources only.
- `-f NAME` now strips only a trailing `.xml`, `.json`, or `.jsonl` extension, so `-f example.com` writes `example.com.json` instead of `example.json`.
- Censys now needs a Personal Access Token in `censys.token` (with optional `censys.organization_id`) instead of `censys.id` and `censys.secret`. The `haveibeenpwned` source is now keyless; a paid HIBP key belongs under the new `hibpverified` block. An existing `~/.theHarvester/api-keys.yaml` is read instead of the bundled template, so compare it with the new template and move these keys.

### Added
- Added capability selectors `subdomains`, `emails`, `ips`, `asns`, `urls`, `people`, and `breaches` for `-b` and REST `sources`. Selectors are case-insensitive, form a union, can be mixed with source names, and select only P0 passive sources; P1 DNS and P2 direct sources run only when named.
- Added OTI Labs Domain Intelligence passive discovery of subdomains and resolved host addresses, configured with `otilabs.key`. An [OTI Labs key](https://oti-labs.com/free-api-key) (`oti_...`) goes directly to the API, and any other key uses the RapidAPI gateway. Neither route follows HTTP redirects.
- Added Profundis passive subdomain discovery with `profundis.key` and an optional `profundis.max_credits` spending ceiling per request (default `10`), independent of the `-l` result limit.
- Added keyless Subdomain API passive subdomain discovery through `subdomainapi`.
- Added keyless VantaPrism passive discovery of subdomains and login URLs seen in infostealer logs. Results are limited to the exact target. URLs are saved without user info, query strings or fragments. A run is reported as partial when the provider's employee or user URL list reaches its cap.
- Added WhoisFreaks passive subdomain discovery from the WhoisFreaks Subdomains Lookup API with API-key configuration in `api-keys.yaml`. Pagination uses page numbers of up to 100 records per page and stops at the reported `total_pages` or on an empty page, and a page whose `current_page` does not match the request is reported as an invalid response. The `-l` limit counts returned records and caps logical page requests at the number of full pages it needs: a run stopped by the limit is saved as `completed/result-limit`, and one that reaches the request cap on short pages before the limit as `partial/request-limit`. A zero-record answer is a normal end of the run, and a `429` keeps hostnames from earlier pages and is saved as `partial/http-429`, or as `rate-limited/http-429` when there are none. The transport rejects redirects and reports oversized JSON as `partial/response-limit`. The adapter does not retry pages, although aiohttp may resend an idempotent request.
- Added SearchApi search discovery for subdomains and emails with API-key configuration in `api-keys.yaml`, page-number pagination that follows the response's `pagination.next` and is bounded at ten pages per query (reported as partial coverage when reached), links counted once across pages and across the two queries while new snippet text from a repeated link is still parsed, zero-result answers treated as a normal end of the query, and host evidence for `google.com/goto` redirect rows taken from the row's own `domain` and `displayed_link` so no Google address is reported.
- Added SpecStream search discovery for subdomains and emails with API-key configuration in `api-keys.yaml`. The source requests up to ten pages each for an exact-match query and a `site:` query. Each distinct link counts once toward the result limit, and new text from repeated links is still parsed. Reaching the result limit on valid pages completes the run. When more pages are available beyond the ten-page window, the run reports partial coverage if the result limit is unmet or unset.
- Added Outcrawl search discovery for subdomains and emails with API-key configuration in `api-keys.yaml`, one exact-match and one `site:` query per run of at most twenty hits each, each link counted once against the result limit while text from repeated links is still parsed, a second request sized to leave room for repeated links, and partial coverage reported when a twenty-hit window is full.
- Added keyless ScanMalware passive subdomain discovery from its public scan archive: Certificate Transparency DNS names, hosts a browser contacted while the service rendered pages on the domain, and the hosts of archived scans. The operator limit bounds the requested certificate names and the distinct hostnames taken from archived scans, so repeated scans of one host do not use it up, and degraded or truncated provider coverage is reported as partial.
- Added DarkEye breach discovery covering Have I Been Ransomed? and Breach House, with one optional key per product under `darkeye` in `api-keys.yaml` (either one is enough), returning one breach name per ransomware leak, data breach, access lead or stealer log indexed for the domain, labelled with the product and category of the record, with Have I Been Ransomed? page-number pagination driven by the provider's `has_next`, deduplication across pages and across the two products, Breach House records kept only when they belong to the domain, and the result limit bounding billed requests.
- Added Serply search discovery for subdomains and emails with API-key configuration in `api-keys.yaml`, start-offset pagination bounded at ten pages per query, per-query link deduplication that stops a query once a page repeats the previous window, and client-side trimming because the provider treats `num` as an approximate cap.
- Added JSMON passive subdomain discovery with API-key configuration in `api-keys.yaml`, automatic pagination, unlimited-result mode, and retained partial results when quota or rate limits stop collection.
- Added target-scoped saved-run reporting through `harvest-report contributions` and `harvest-report targets`, with safe one-target defaults and explicit all-target aggregation.
- Added read-only hostname comparisons through `harvest-report hostname-changes`, the REST API, and HarvestView. Comparisons require the same target and source list, retain incomplete source outcomes, and interpret saved DNS evidence without claiming current network state.
- Added authenticated REST and HarvestView export of every completed run as a portable SQLite database without queue, cancellation, worker-lease, or legacy-observation state.
- Added a catalog-derived offline provider-contract gate that fails on missing, unknown, or duplicate source coverage while keeping live checks outside routine CI.
- Added sourced ASN organization attribution from URLScan, ONYPHE, and Shodan, linked to the exact hostname or IP evidence and retained in SQLite, JSONL, the API, CLI output, and HarvestView without claiming ownership or scope.
- Added bounded RouteViews routing enrichment for exact discovered IPs with sourced ASN attribution, or explicit ASN, IP, and CIDR targets, retaining typed origin, BGP-route, and RPKI evidence as external relationships without expanding active scope.
- Added route-aware `--no-hosts` and REST/HarvestView `no_hosts` filtering that skips hostname-only sources while retaining non-host evidence from mixed sources.
- Added bounded, keyless `crt.name` composite-index discovery as a separate source alongside `crtsh`, retaining only descendant-hostname candidates from its streamed response.
- Added bounded, keyless APIs.guru discovery through exact target-domain directory lookups, retaining only target-scoped hostnames, contact emails, and URLs from preferred OpenAPI specifications.
- Added bounded virtual host discovery over harvested or operator-supplied literal-IP endpoints, with aligned HTTP `Host` and TLS SNI, synthetic unknown-host controls, hard request and runtime limits, and structured observations on canonical hostname results in JSONL, SQLite, the API, and HarvestView.
- Added HarvestView, an authenticated local browser workspace backed by a durable single-worker `/api/v1` run lifecycle with cancellation, deadlines, JSONL and portable SQLite interchange, retained partial evidence, and real-browser regression coverage.
- Added authenticated HarvestView bulk scheduling with timezone-aware once, hourly, daily, weekly, and monthly recurrences, editable future settings, upcoming-occurrence previews, durable per-target dispatch reservations, pause/resume and run-now controls, skip-or-queue overlap policy, and a private SQLite control plane that submits ordinary finite runs without entering portable evidence exports.
- Added a pinned, non-root Docker Compose deployment for HarvestView and the REST API with localhost-only publishing, file-secret authentication, private durable run storage, and an authenticated API health check.
- Added bounded recursive DNS discovery with three-vantage consensus, closest-encloser wildcard controls, exact-address PTR evidence, and hard query, depth, runtime, and zero-yield limits.
- Added an authenticated HIBP verified-domain source for CLI and `/api/v1` runs that retains normalized account emails and stable breach names without retaining the raw account mapping.
- Added keyless Shodan Certificate Transparency hostname discovery with bounded requests and offline response contracts.
- Added bounded, keyless subdomain discovery through Arquivo.pt's public CDX API with offline response contracts.
- Added transactional SQLite storage and loading for completed full-pipeline runs without changing legacy result rows.
- Added deterministic JSONL report companions finalized after selected one-shot actions complete.
- Added a unified model and SQLite schema for active-action provenance and screenshot artifact metadata.
- Added authenticated bulk import for completed runs from validated theHarvester SQLite databases.
- Added bounded custom endpoint-path input for REST API scans without exposing server-side file paths.
- Recorded DNS resolution, recursive DNS, DNS brute force, and PTR lookup outcomes through the unified action model.
- Recorded takeover, Shodan, and API endpoint scan outcomes through the unified action model.
- Added normalized BuiltWith framework, language, server, CMS, and analytics findings to JSONL and completed-result SQLite output.
- Added DNSDB passive DNS discovery with API key configuration, shared transport handling, result parsing, and offline tests ([9b41b78e](https://github.com/laramies/theHarvester/commit/9b41b78e), [aba9fec6](https://github.com/laramies/theHarvester/commit/aba9fec6)).
- Added bounded anonymous Sourcegraph current-file search for descendant-hostname candidates mentioned in code.
- Added `-v` and `--verbose` diagnostic logging while keeping normal operator output available at the default log level ([8a7b8b71](https://github.com/laramies/theHarvester/commit/8a7b8b71)).
- Added an opt-in passive-provider smoke workflow and a network guard that keeps routine tests offline by default ([72e5820f](https://github.com/laramies/theHarvester/commit/72e5820f)).
- Added root contributor and security policies, structured issue forms, repository agent guidance, discovery terminology, and an operator-focused documentation wiki ([d090a29a](https://github.com/laramies/theHarvester/commit/d090a29a), [7c491ef5](https://github.com/laramies/theHarvester/commit/7c491ef5), [8b9d420b](https://github.com/laramies/theHarvester/commit/8b9d420b)).

### Changed
- Custom `-w` wordlists now use UTF-8 first and fall back to the system encoding only when UTF-8 decoding fails. To preserve paths in older files, open them in their original encoding and save them as UTF-8.
- `-f NAME` now strips only a trailing `.xml`, `.json`, or `.jsonl` extension (case-insensitive) and keeps other dots, so `-f example.com` now writes `example.com.json`, `example.com.jsonl`, and `example.com.xml` instead of `example.json`, `example.jsonl`, and `example.xml`. Scripts that read the old names should use `-f example` to keep them. Reports written earlier stay at their old paths and are not renamed. Nested extensions follow the same rule: an old `-f archive.json.bak` run wrote `archive.json.json`, `archive.json.jsonl`, and `archive.json.xml`, and `-f archive.json.jsonl` keeps those names, while `-f archive.json` strips `.json` and writes `archive.*`.
- Scoped `--proxies` to supported HTTP(S) requests while allowing DNS queries through operator-selected recursive resolvers in the same run.
- Raised the minimum supported Python version to 3.14, selected it for source checkouts, and limited release validation to that runtime.
- Replaced the maintenance-only UltraJSON dependency with Python's standard `json` module for provider payloads and legacy reports, removing the native runtime extension without changing JSONL or API serialization.
- Centralized passive-source completion reporting in an immutable `SourceExecutionReport` returned by adapters, with the source runner alone deriving partial and no-result outcomes from retained evidence; removed mutable per-adapter `execution_status` and `stop_reason` state and made the runner reject adapters that still expose either field.
- Updated BeVigil, Dymo, FOFA, FullHunt, Hunter.how, Netlas, ONYPHE, SecurityScorecard, SecurityTrails, SherlockEye, SubdomainFinder C99, VirusTotal, WhoisXML, and ZoomEye provider contracts to retain scoped partial evidence and report authentication, quota, transport, HTTP, and malformed-response outcomes truthfully. FOFA and ONYPHE now honor the operator result limit across documented pagination, while ZoomEye uses the current `POST /v2/search` API and no longer stops after five empty result pages.
- Replaced runtime takeover fingerprint downloads and global body-substring matches with pinned provider-gated DNS, wildcard controls, and compound HTTP rules. Every checked hostname is now stored as an indicator, no-indicator, or inconclusive outcome with typed DNS, HTTP, rule, and error details in JSONL, SQLite, the API, and HarvestView. Direct checks share one cookie-free HTTP session, keep bounded response bodies, and rely on the whole-run deadline instead of silently inheriting aiohttp's default timeout.
- HarvestView now summarizes retained evidence and producer health at a glance, links directly to execution outcomes that need attention, and keeps evidence values ahead of optional actions on mobile. Its source picker reports credential readiness without exposing values, prevents unavailable source selections, and replaces the mobile nested-scroll catalog with collapsible activity groups.
- Routed discovery sources through immutable source jobs with bounded `TaskGroup` ownership, typed outcomes, and native cancellation propagation instead of queuing live coroutine objects.
- Discovery now uses a fixed pool of three source workers by default. CLI `-j` or `--source-workers`, REST
  `source_workers`, and HarvestView can set another positive count without skipping sources or limiting their results.
- Replaced Shodan's synchronous Python SDK with cancellable async Host API requests that honor configured proxies, query every unique resolved IPv4, paginate target-bound hostname and TLS-certificate searches without an adapter-specific result cap, retain successful partial results, and add no source-local deadline. Shodan now stores one canonical `shodan-host` result per IP with every normalized TCP or UDP service and scoped certificate CN/SAN metadata in native JSONL, SQLite, API, and HarvestView details instead of an escaped JSON value.
- Reworked screenshot scans to use one bounded aiohttp session and one shared browser, with isolated per-target contexts, status-based reachability, and deterministic async cleanup.
- Migrated BuiltWith to the current v23 Domain API with privacy-preserving request controls, nested result parsing, and truthful partial or failed outcomes.
- Migrated Censys discovery from the deprecated Python Search SDK to the Censys Platform API, using a Personal Access Token and optional organization ID.
- API endpoint scans now attempt every configured path by default while retaining fixed concurrency, per-request timeouts, retries, and a per-response body limit; explicit library request and runtime limits still report partial coverage.
- Removed the transport-wide delay before reading ready HTTP responses, bounded Wayback Archive to 30 seconds and Common Crawl to 120 seconds, kept both sources within the requested result limit, and made long-source progress visible in verbose mode. Common Crawl now requests one page at a time instead of bursting page batches.
- Made Baidu prefer direct browser-backed site queries with an HTTP fallback, and made Baidu, crt.sh, HackerTarget, Have I Been Pwned, Mojeek, OTX, and Robtex report blocked, malformed, or transport failures truthfully. Also fixed HackerTarget CSV parsing and Robtex AAAA results.
- Hardened BufferOver, ProjectDiscovery, DNSDumpster, ONYPHE, and URLScan parsing and result attribution, including scoped typed results and bounded URLScan pagination.
- Made `harvestview` the sole launcher for the local web application and REST API.
- Standardized SQLite, JSONL, API, and HarvestView result names on `hostname` and `ip` without a presentation alias.
- Standardized URL-producing adapters, JSON, JSONL, SQLite, and API evidence on one `url` result kind while preserving producer provenance.
- Replaced the unversioned and provider-specific REST routes with one authenticated `/api/v1` source and run contract shared with CLI execution semantics.
- Migrated Pentest-Tools discovery to its API v2 Bearer-authenticated scan, status, and output endpoints.
- Included HIBP verified-domain in `all` and matching capability selectors like every other P0 source.
- Changed `-b all` to select every cataloged P0 passive source once while leaving P1 DNS and P2 direct sources available through explicit selection.
- Expanded Common Crawl discovery to use every unique crawl ending within one year of the newest catalog entry (or every cataloged crawl when the result limit is disabled), validate catalog endpoints, follow every page the index reports without a per-query page cap, stop a query after three consecutive page errors, and enforce the CLI result limit across page requests. The source's 120-second runtime limit bounds the whole run and keeps collected hosts as partial evidence ([249ce64b](https://github.com/laramies/theHarvester/commit/249ce64b), [70470cd8](https://github.com/laramies/theHarvester/commit/70470cd8)).
- Completed bounded pagination for Wayback Archive and Cert Spotter, including continuation handling, truncation diagnostics, and preservation of partial results on provider failures ([df6ff2c9](https://github.com/laramies/theHarvester/commit/df6ff2c9), [f85a08ff](https://github.com/laramies/theHarvester/commit/f85a08ff)).
- Routed operator messages and diagnostics through logging, preserved host logging policy and existing handlers, and configured logging for the API service ([8a7b8b71](https://github.com/laramies/theHarvester/commit/8a7b8b71)).
- Added credential configuration adapters, deferred proxy configuration loading until required, and retained compatibility accessors such as `Core.brave_key()` ([ccd91176](https://github.com/laramies/theHarvester/commit/ccd91176)).
- Centralized hostname scope normalization for parser and storage boundaries, including case-insensitive targets, trailing dots, exact leading `www.` labels, and DNS-label boundary matching ([c0a0b653](https://github.com/laramies/theHarvester/commit/c0a0b653), [a474f086](https://github.com/laramies/theHarvester/commit/a474f086), [70470cd8](https://github.com/laramies/theHarvester/commit/70470cd8)).
- Replaced deprecated hostname resolution with `getaddrinfo`-based handling ([6a847435](https://github.com/laramies/theHarvester/commit/6a847435)).
- Reworked routine CI to use read-only permissions, non-mutating Ruff checks, offline tests, and explicit opt-in live provider checks ([72e5820f](https://github.com/laramies/theHarvester/commit/72e5820f)).
- Grouped GitHub Actions, Python, and Docker Dependabot updates with a seven-day cooldown, and added a seven-day `uv` dependency freshness window ([7a947b66](https://github.com/laramies/theHarvester/commit/7a947b66), [52a79cdb](https://github.com/laramies/theHarvester/commit/52a79cdb)).
- Updated runtime dependencies: `aiohttp` to `3.14.4`, `beautifulsoup4` to `4.15.0`, `certifi` to `2026.6.17`, `fastapi` to `0.138.1`, and `uvicorn` to `0.52.1`.
- Added `sqlalchemy` `2.0.51` as a runtime dependency for the local results database and the HarvestView schedule control database.
- Removed the runtime dependencies `aiofiles`, `aiomultiprocess`, `censys`, `dnspython`, `lxml`, `retrying`, `shodan`, `slowapi`, and `ujson`, and moved `httpx` to the development group because only the tests use it.
- Removed `mypy` 2.1.0, `mypy-extensions`, `types-certifi`, `types-chardet`, `types-ujson`, and `wheel` from the development group; type checking uses `ty`, updated to `0.0.72`. Added `pytest-playwright` `0.8.0` and `trustme` `1.2.1`, and updated `pytest` to `9.1.1` and `ruff` to `0.16.3`.
- Updated CI and container maintenance pins, including `actions/checkout`, `astral-sh/setup-uv`, `astral-sh/ruff-action`, `github/codeql-action`, StepSecurity Harden-Runner, Docker actions, and the Python base image.
- Expanded offline regression coverage for discovery providers, configuration contracts, logging, output, documentation, workflow policy, and scope boundaries.

### Removed
- Removed the `restfulHarvest` console script and the `theHarvester.restfulHarvest` module. Use `harvestview`, or `python -m theHarvester.harvestview`, to start HarvestView and the REST API.
- Removed the single-range `reverse_all_ips_in_range` Python helper. Use `reverse_ip_ranges((iprange,), callback, nameservers)`; see the 5.0 migration guide.
- Removed API endpoint post-scan path-pattern logging, which did not contribute findings or perform further scanning.
- Removed the unused legacy `-e`/`--dns-server` CLI option and internal field; use `--dns-resolvers` to select resolver addresses.
- Removed the unused legacy SecurityTrails parser that stripped leading `www.` labels outside the shared hostname-scope boundary.
- Removed the mutable runtime takeover fingerprint download and silent handwritten fallback rules.
- Removed the inert legacy source identifiers `linkedin`, `linkedin_links`, `netcraft`, `omnisint`, `sublist3r`, and `zoomeyeapi`; use the source catalog and shared factory registry for supported providers.
- Removed the unavailable Venacus source and its `venacus` API key block.
- Removed the obsolete bundled IP-range and resolver snapshots.
- Removed the REST API's built-in SlowAPI request limiter and its launcher option without adding a replacement.
- Removed the duplicate `chaos` source name and module; ProjectDiscovery remains available through `projectdiscovery` with the same dataset and credential.
- Removed Bitbucket domain discovery because its current REST APIs require workspace, repository, or user scope that the domain-only CLI contract cannot provide.
- Removed the nonfunctional ThreatCrowd source because its service hostnames terminate at deleted AWS load balancers and return NXDOMAIN; OTX remains available through its separate adapter.

### Fixed
- `bin/theHarvester` and `bin/harvestview` now run the checkout they live in. They use the checkout's `.venv` interpreter when present, instead of importing a system-installed theHarvester package such as a distribution's 4.11.1.
- Fixed proxied POST requests so they retain the request method, body, and query parameters.
- Kept only names of the target domain from reverse DNS lookups: `mail.notexample.com` is no longer listed for `example.com`, and names in upper case are no longer lost.
- Closed the portable SQLite export before serving or deleting it so Windows can release the temporary file.
- Protected Windows report output from reserved device names and expanded the native home-directory prefix. Configuration files now use UTF-8 first and fall back to the system encoding if UTF-8 decoding fails.
- Preserved valid SpecStream observations when another row or the next-page cursor is malformed.
- Wrote legacy XML reports in UTF-8 on all platforms and restored the CLI's display of newly found rows after DNS brute force.
- Preserved provider HTTP, transport, and malformed-response failures in saved source outcomes so incomplete collection remains uncertain in hostname comparisons; restored JSON response decoding for DeHashed and Leak-Lookup.
- Kept the parent hostname of wildcard certificate names from Censys and VirusTotal, for example `dev.example.com` for `*.dev.example.com`, instead of dropping the name.
- Made explicit HTTP proxy mode fail closed with a sanitized `proxy-unavailable` source outcome, and kept one proxy identity and session across the CriminalIP scan, poll, and report conversation.
- Reused one connection pool, proxy identity, and cookie jar across Censys and GitHub Code pagination while keeping provider sessions isolated and cancellation-safe.
- Sent a stable, versioned theHarvester identity with provider and API requests while preserving explicit browser identities for sources that require them.
- Kept API endpoint scan URLs canonical instead of prefixing targets onto already complete URLs.
- Made DeHashed pagination honor the CLI limit, retain only normalized email and IP evidence, and discard raw breach rows; aligned LeakIX with its authenticated subdomain endpoint and documented rate-limit retry.
- Added offline contracts for explicitly selected DNS and direct sources, retained normalized Pentest-Tools host and IP results, hardened Shodan InternetDB and SubdomainFinder C99 evidence boundaries, and removed Windvane's implicit DNS-guessing fallback while retaining its provider-backed source.
- Retained relevant GitLab project, profile, and website URLs in consolidated JSONL and SQLite results while excluding unrelated user URLs.
- Standardized BuiltWith and every other URL-producing adapter on `get_urls()`.
- Made ProjectDiscovery reject empty credentials, report HTTP and malformed-response failures, and preserve supported subdomain response shapes.
- Made Fofa reject incomplete credentials, report HTTP and malformed-response failures, normalize scoped hosts, and discard invalid IP values.
- Made FullHunt reject empty credentials, report HTTP and malformed-response failures, and isolate malformed host records.
- Made Hudson Rock HTTP failures status-aware, bounded rate-limit retries, removed trailing request delays, isolated malformed provider items, and retained infostealer details in completed JSONL and SQLite results.
- Made the public Have I Been Pwned breach catalogue keyless, added offline response contracts, and retained stable breach names in completed JSONL and SQLite results.
- Fixed THC rate-limit exhaustion so terminal failures are reported without sleeping after the final attempt, with offline recovery, non-success, and malformed-response contracts.
- Made RapidDNS, Robtex, and Subdomain Center HTTP failures report the source and response status before parsing.
- Fixed GitHub code-search fragment limits, boundary separation, and malformed-page termination with offline provider tests.
- Fixed GitLab public discovery scope normalization, request bounds, and default-branch README requests.
- Fixed Baidu, Mojeek, and Yahoo page-response separation and Brave missing-credential reporting, with offline web-search provider contract coverage.
- Fixed DNS candidate validation to omit names without usable A, AAAA, or CNAME evidence, normalize and deduplicate IPv4, IPv6, and canonical-name records, and preserve the existing `Checker.check()` and `DnsForce.run()` return shape.
- Fixed Brave result limits, malformed Mojeek responses, DuckDuckGo provider and parser boundaries, Baidu verification status reporting, invalid Robtex reverse lookups, and transient crt.sh failures ([72c0d9eb](https://github.com/laramies/theHarvester/commit/72c0d9eb), [48be3ccd](https://github.com/laramies/theHarvester/commit/48be3ccd), [6e7945b5](https://github.com/laramies/theHarvester/commit/6e7945b5), [48f959cc](https://github.com/laramies/theHarvester/commit/48f959cc), [1d56dc78](https://github.com/laramies/theHarvester/commit/1d56dc78), [e8d5278b](https://github.com/laramies/theHarvester/commit/e8d5278b), [26adbc49](https://github.com/laramies/theHarvester/commit/26adbc49)).
- Fixed IntelX hostname, email, IP, and URL result normalization and kept its routing source-scoped ([281f6d45](https://github.com/laramies/theHarvester/commit/281f6d45)).
- Fixed Wayback resume-key encoding and made page-limit truncation visible without discarding collected results ([df6ff2c9](https://github.com/laramies/theHarvester/commit/df6ff2c9)).
- Fixed Cert Spotter pagination termination, malformed response handling, provider error reporting, and partial-result preservation ([f85a08ff](https://github.com/laramies/theHarvester/commit/f85a08ff)).
- Fixed Common Crawl handling for malformed JSON lines, malformed or non-string record URLs, invalid page counts, oversized provider pagination, and result-limit accounting; also resolved the associated `ty` catalog access diagnostic ([249ce64b](https://github.com/laramies/theHarvester/commit/249ce64b), [70470cd8](https://github.com/laramies/theHarvester/commit/70470cd8), [d634d835](https://github.com/laramies/theHarvester/commit/d634d835)).
- Fixed parser scope edge cases and uppercase encoded slashes so normalized in-scope hosts and emails are retained without admitting lookalike domains ([c0a0b653](https://github.com/laramies/theHarvester/commit/c0a0b653), [6d4f196c](https://github.com/laramies/theHarvester/commit/6d4f196c)).
- Fixed verbose logging state restoration, handler preservation, diagnostic visibility, and separation from operator-facing output ([8a7b8b71](https://github.com/laramies/theHarvester/commit/8a7b8b71)).

### Security
- Removed Dehashed credential rows and passwords from operator output and prevented secrets or raw provider payloads from flowing into verbose logs ([8a7b8b71](https://github.com/laramies/theHarvester/commit/8a7b8b71)).
- Hardened GitHub Actions with least-privilege permissions, immutable action pins, disabled checkout credential persistence, non-mutating CI, and isolation of live reconnaissance from routine tests ([6e233db0](https://github.com/laramies/theHarvester/commit/6e233db0), [72e5820f](https://github.com/laramies/theHarvester/commit/72e5820f)).

## [4.11.1] - 2026-06-03

### Added
- Added Sherlockeye reverse lookup and AI-powered OSINT support, including source registration, API key configuration, README documentation, and discovery tests ([2f5ba88b](https://github.com/laramies/theHarvester/commit/2f5ba88b)).

### Changed
- Updated runtime dependencies: `aiohttp` to `3.14.0`, `fastapi` to `0.136.3`, and `uvicorn` to `0.48.0`.
- Updated development dependencies: `pytest-asyncio` to `1.4.0`, `ruff` to `0.15.15`, and `ty` to `0.0.42`.
- Updated CI and container maintenance pins, including `actions/checkout`, `github/codeql-action`, Docker build/login/metadata actions, and the Python Docker base image digest.
- Updated the package version to `4.11.1`.

## [4.11.0] - 2026-05-23

### Added
- Added Mojeek search engine support, including module registration, API key configuration, and tests ([06d8fc48](https://github.com/laramies/theHarvester/commit/06d8fc48), [cbc1a48a](https://github.com/laramies/theHarvester/commit/cbc1a48a), [0d0adfce](https://github.com/laramies/theHarvester/commit/0d0adfce), [ee4f8707](https://github.com/laramies/theHarvester/commit/ee4f8707)).
- Added Dymo API data verifier source with API key configuration and discovery tests ([131e2381](https://github.com/laramies/theHarvester/commit/131e2381)).
- Added Shodan InternetDB as a discovery data source ([a379d54d](https://github.com/laramies/theHarvester/commit/a379d54d)).
- Added Repology packaging status badge to the README ([912cfd5a](https://github.com/laramies/theHarvester/commit/912cfd5a)).

### Changed
- Replaced API `UJSONResponse` usage with `JSONResponse` and centralized API key field handling in `Core` ([acf099f6](https://github.com/laramies/theHarvester/commit/acf099f6)).
- Expanded Ruff lint coverage and applied related formatting and lint fixes across the codebase ([ba0fd5df](https://github.com/laramies/theHarvester/commit/ba0fd5df), [cdda0d1c](https://github.com/laramies/theHarvester/commit/cdda0d1c), [f334c489](https://github.com/laramies/theHarvester/commit/f334c489), [40933a4f](https://github.com/laramies/theHarvester/commit/40933a4f), [31f9c932](https://github.com/laramies/theHarvester/commit/31f9c932)).
- Updated README packaging/version layout and badge spacing ([4fa1431c](https://github.com/laramies/theHarvester/commit/4fa1431c), [b7e3ca27](https://github.com/laramies/theHarvester/commit/b7e3ca27), [255cd8b5](https://github.com/laramies/theHarvester/commit/255cd8b5)).
- Updated the package version to `4.11.0` ([31dd70d5](https://github.com/laramies/theHarvester/commit/31dd70d5)).
- Updated dependencies and CI actions, including `aiohttp`, `fastapi`, `lxml`, `mypy`, `playwright`, `requests`, `ruff`, `ty`, `uvicorn`, `winloop`, Docker actions, CodeQL, `setup-uv`, and StepSecurity Harden-Runner.

### Removed
- Removed `qwant` from the service list ([6370063f](https://github.com/laramies/theHarvester/commit/6370063f)).

### Fixed
- Fixed BuiltWith handling for `text/json` responses by passing `content_type=None` ([e4da0efa](https://github.com/laramies/theHarvester/commit/e4da0efa)).
- Surfaced underlying worker exceptions when work items fail ([4fb1ad7e](https://github.com/laramies/theHarvester/commit/4fb1ad7e)).

### Security
- Hardened API authentication handling and fixed related type lint issues ([98dbda9a](https://github.com/laramies/theHarvester/commit/98dbda9a)).
- Hardened GitHub Actions with StepSecurity remediation and follow-up Harden-Runner updates ([f108bf65](https://github.com/laramies/theHarvester/commit/f108bf65)).

## [4.10.1] - 2026-02-22

### Changed
- Updated Censys integration to align with current API documentation ([67419190](https://github.com/laramies/theHarvester/commit/67419190)).
- Updated RocketReach integration to align with latest API documentation and tests ([ffc7420d](https://github.com/laramies/theHarvester/commit/ffc7420d)).
- Refactored async file handling in CLI paths: replace blocking path calls with awaited operations and improve path sanitization ([e98bf5bb](https://github.com/laramies/theHarvester/commit/e98bf5bb), [607016a1](https://github.com/laramies/theHarvester/commit/607016a1)).
- Migrated packaging/build configuration to `flit-core` and updated entrypoint/version wiring ([d2cae0be](https://github.com/laramies/theHarvester/commit/d2cae0be)).
- Refactored and standardized output utilities, with new regression tests for output formatting and dedup helpers ([fa2dedd3](https://github.com/laramies/theHarvester/commit/fa2dedd3)).
- Updated dependencies: bump `fastapi`, `playwright`, `ruff`, `ty`, and `uvicorn` ([1dfa6e98](https://github.com/laramies/theHarvester/commit/1dfa6e98), [46865337](https://github.com/laramies/theHarvester/commit/46865337), [c1ac137d](https://github.com/laramies/theHarvester/commit/c1ac137d), [7eaec4da](https://github.com/laramies/theHarvester/commit/7eaec4da)).
- Updated packaging dependency `wheel` to `0.46.3` ([46865337](https://github.com/laramies/theHarvester/commit/46865337)).

### Fixed
- Fixed CriminalIP integration for current API behavior, including safer scan/report handling and hostname normalization (issue #2229) ([06c2fbd9](https://github.com/laramies/theHarvester/commit/06c2fbd9)).
- Fixed Shodan engine processing to return hostnames consistently and avoid worker processing errors (issue #2227) ([419291a3](https://github.com/laramies/theHarvester/commit/419291a3)).
- Fixed Bitbucket search flow so discovery runs successfully ([a1968f71](https://github.com/laramies/theHarvester/commit/a1968f71)).
- Improved module API key error messages for clearer diagnostics ([e1b775e3](https://github.com/laramies/theHarvester/commit/e1b775e3)).
- Improved BuiltWith URL handling logic in CLI processing ([15872350](https://github.com/laramies/theHarvester/commit/15872350)).

## [4.10.0] - 2026-01-18

### Added
- LeakIX API key support and improved request header configuration ([31861c19](https://github.com/laramies/theHarvester/commit/31861c19)).
- Bitbucket API key entry in `theHarvester/data/api-keys.yaml` ([6be673fa](https://github.com/laramies/theHarvester/commit/6be673fa)).
- Fix issue #469 Add socks proxy support ([e38bb8fb](https://github.com/laramies/theHarvester/commit/e38bb8fb)).

### Changed
- CI: switch GitHub workflow to `ruff-action` for linting and formatting ([8ddcd1a8](https://github.com/laramies/theHarvester/commit/8ddcd1a8)).
- Dockerfile: add `apt-get update/upgrade` and clean up apt cache layers ([3a5d504b](https://github.com/laramies/theHarvester/commit/3a5d504b)).
- Dependencies updated: bump `aiodns`, `ruff`, `ty`, `filelock`, and `librt` ([40759146](https://github.com/laramies/theHarvester/commit/40759146)).
- Codebase formatting and lint fixes applied (Ruff) ([7c6dec53](https://github.com/laramies/theHarvester/commit/7c6dec53)).
- Tests: expand proxy parameter default structure to include both `http` and `socks5` fields ([bc2fce07](https://github.com/laramies/theHarvester/commit/bc2fce07)).
- `api-keys.yaml` synchronized with `Core` API key references; add consistency test coverage ([ffe1f3a8](https://github.com/laramies/theHarvester/commit/ffe1f3a8)).

### Removed
- `Core.bing_key()` removed ([814c7811](https://github.com/laramies/theHarvester/commit/814c7811)).

### Fixed
- Fix mypy type-checking errors ([0991356b](https://github.com/laramies/theHarvester/commit/0991356b)).

### Security
- Improve input sanitization and add security-focused tests ([3d7489c9](https://github.com/laramies/theHarvester/commit/3d7489c9)).

[Unreleased]: https://github.com/laramies/theHarvester/compare/5.0.0...master
[5.0.0]: https://github.com/laramies/theHarvester/compare/4.11.1...5.0.0
[4.11.1]: https://github.com/laramies/theHarvester/compare/4.11.0...4.11.1
[4.11.0]: https://github.com/laramies/theHarvester/compare/4.10.1...4.11.0
[4.10.1]: https://github.com/laramies/theHarvester/compare/4.10.0...06520b40
[4.10.0]: https://github.com/laramies/theHarvester/compare/4.9.2...4.10.0
