# Configuration and API keys

theHarvester reads `api-keys.yaml` and `proxies.yaml` from the first matching directory:

1. `~/.theHarvester/`
2. `/etc/theHarvester/`
3. `/usr/local/etc/theHarvester/`

If no file exists, theHarvester creates the default template under `~/.theHarvester/`. Save configuration files as UTF-8. The reader uses the system encoding only if UTF-8 decoding fails. If a legacy file contains non-ASCII values, open it in its original encoding and save it as UTF-8 to preserve those values.

## Provider credentials

Run theHarvester once to create the user configuration, then edit:

```bash
vi ~/.theHarvester/api-keys.yaml
chmod 600 ~/.theHarvester/api-keys.yaml
```

On Windows, open the user configuration from PowerShell with `notepad "$env:USERPROFILE\.theHarvester\api-keys.yaml"`. Keep credentials in a directory accessible only to the intended Windows account and administrators. Windows uses filesystem access control lists for these permissions.

Keep the complete generated template and fill only the providers you intend to use. Some providers require more than one field:

```yaml
apikeys:
  censys:
    token: your-censys-personal-access-token
    organization_id: your-censys-organization-id

  github:
    key: your-github-token

  hibpverified:
    key: your-hibp-api-key

  routeviews:
    key: your-routeviews-api-key

  tomba:
    key: your-tomba-key
    secret: your-tomba-secret
```

Do not commit populated configuration files. Prefer provider credentials scoped to the minimum access the provider supports.

The [README source matrix](https://github.com/laramies/theHarvester/blob/dev/README.md#discovery-sources) lists each source's result routes, activity class, and credential requirement. Every source name links to its provider's site or documentation for current plans, quotas, and terms. The executable source catalog is the authoritative inventory.

### Provider notes

| Provider | Configuration and behavior |
| --- | --- |
| Censys | `censys.token` is a Censys Platform Personal Access Token. Set `organization_id` to search through an entitled organization. The source uses the Global Search API, which Free accounts cannot access because they are limited to asset lookups. Search API ID and secret fields are not accepted. |
| DarkEye | Set `darkeye.haveibeenransom_key`, `darkeye.breachhouse_key`, or both under `apikeys` in `api-keys.yaml`, then run `uv run theHarvester -d example.com -b darkeye`. The source queries each DarkEye product that has a key and returns one breach name per record: the victim or dump title, the group or channel, and the product and category (ransomware leak, data breach, access lead or stealer log). Have I Been Ransomed? matches the exact domain, without subdomains, and each page of 20 leaks is one request against the key's daily quota, so `-l` bounds the number of requests as well as results. Breach House is one text search per domain, at most 200 records per category; records whose website is another domain are left out, and a record listed by both products is returned once. It never retrieves leaked records. See [Have I Been Ransomed? API](https://haveibeenransom.com/howapi) and [Breach House API](https://breach.house/docs) for the APIs, current plans and quotas. |
| HIBP verified domains | `hibpverified` queries [HIBP's authenticated verified-domain endpoint](https://haveibeenpwned.com/API/v3#BreachedDomain). Select it by name, through the `breaches` capability, or with `all`. Without a configured key, it is skipped like other unavailable keyed sources. Live use requires a user-owned paid HIBP API key and a domain verified in that account. The keyless `haveibeenpwned` source queries only the public breach catalogue. |
| JSMON | Set `jsmon.key` under `apikeys` in `api-keys.yaml`, then run `uv run theHarvester -d example.com -b jsmon -l 0`. Pagination follows the API's reported pages; `-l 0` removes the local result cap. HTTP 403 or 429 stops collection without retrying and preserves earlier results. See [JSMON](https://subdomains.jsmon.sh/login) for current access limits. |
| Outcrawl | Set `outcrawl.key` under `apikeys` in `api-keys.yaml`, then run `uv run theHarvester -d example.com -b outcrawl -l 40`. The source sends two web searches per run, an exact-match query and a `site:` query, and each returns at most twenty ranked hits, so a run makes at most two requests. Each link counts once against `-l`, but text from a repeated link is still parsed. The second request asks for room for the links already seen, up to twenty, because it can repeat them; search is billed on the hits returned, so those repeated hits are billed too. A full twenty-hit window is reported as partial coverage (`provider-limit`). See [Outcrawl search](https://outcrawl.ai/docs/search/overview) for the API and how search is billed, and [Outcrawl pricing](https://outcrawl.ai/pricing) for current plans. |
| Profundis | Set `profundis.key` and optionally `profundis.max_credits` under `apikeys`. The latter is a per-request spending ceiling (default `10`, integer `1`–`100000`), independent of `-l`, which only limits retained hostnames. `-l 0` still respects this spending ceiling. The source makes one request without retries and reports partial results if a credit or provider limit stops it. API access requires a paid plan or purchased credits. See the [API documentation](https://docs.profundis.io/api/subdomain-enumeration/) for access and billing details. |
| RouteViews | `routeviews.key` is optional. A configured key selects the authenticated endpoint for PeeringDB-verified users and its documented 10-request-per-second allowance. Without a key, the action uses guest access at one request per second. If RouteViews rejects a configured key, the action fails instead of retrying as a guest. Remove the key to select guest access. RouteViews does not document this as a paid subscription. |
| SearchApi | Set `searchapi.key` under `apikeys` in `api-keys.yaml`, then run `uv run theHarvester -d example.com -b searchapi -l 100`. SearchApi reads Google's index. The source sends an exact-match query and a `site:` query. Each request returns at most ten organic rows and is billed against the account's plan. Pagination uses the `page` number, follows the response's `pagination.next` until it is absent or a page returns no results, and is bounded at ten pages per query, so a run makes at most twenty billed requests. `-l` can stop a run early once enough distinct links are collected, but Google's pages overlap and a small limit can still incur the full twenty requests across the two queries, so budget on the page cap rather than on `-l`. A query that still has a next page after ten pages is reported as partial coverage (`provider-limit`), even when the other query then fills `-l`. A link repeated across pages or across the two queries counts once, while any new snippet text it carries is still parsed. Rows that Google serves as `google.com/goto` redirects contribute the row's own `domain` and `displayed_link` as host evidence, never a Google address. The key travels only in the `Authorization` header. See [SearchApi Google API](https://www.searchapi.io/docs/google) for the API and [SearchApi pricing](https://www.searchapi.io/pricing) for current plans and quotas. |
| Serply | Set `serply.key` under `apikeys` in `api-keys.yaml`, then run `uv run theHarvester -d example.com -b serply -l 100`. Serply reads Google's index. Each request returns at most ten organic rows and is billed against the account's plan, so `-l` bounds the number of requests as well as results. Pagination uses the `start` offset, stops once a page repeats the previous window, and is bounded at ten pages per query. See [Serply](https://serply.io/docs) for the API and [Serply pricing](https://serply.io/pricing) for current plans and quotas. |
| SpecStream | Set `specstream.key` under `apikeys` in `api-keys.yaml`, then run `uv run theHarvester -d example.com -b specstream -l 100`. The source requests up to ten pages each for an exact-match query and a `site:` query, with at most ten results per page. The `-l` limit counts distinct links. Repeated links can appear on separately billed pages, so even `-l 2` can use all 20 page requests. New text from a repeated link is still parsed. Reaching the requested result limit on valid pages returns `completed/result-limit`. If a query has more pages beyond the ten-page window and the run finishes below the requested limit or with no result limit, it reports `partial/provider-limit`. [Search API](https://specstream.ai/agents.md) · [Pricing](https://specstream.ai/pricing) |
| VantaPrism | No key is needed. Run `uv run theHarvester -d example.com -b vantaprism`; `-b all` also includes this source. It saves only hostnames and URLs that belong to the target, as `hostname` and `url` findings. The URLs are login pages seen in infostealer logs, so treat them as sensitive evidence. Each URL is reduced to its scheme, host, port and path: user info, query string and fragment are removed before anything is saved. The path is kept as the provider returns it. All other response fields, such as machine counts, malware families and third-party services, are discarded. The same values go to the terminal, SQLite, JSONL and JSON; XML contains the hostnames only. URL lists hold the provider's top entries, so a list that reaches the cap is reported as `partial/result-cap`. See [Domain URLs](https://docs.vantaprism.io/free-osint-api/domain-urls) for what the provider returns and [Limits & caching](https://docs.vantaprism.io/free-osint-api/rate-limits) for current limits. |
| WhoisFreaks | Set `whoisfreaks.key` under `apikeys` in `api-keys.yaml`, then run `uv run theHarvester -d example.com -b whoisfreaks -l 500`. The source reads the [Subdomains Lookup API](https://whoisfreaks.com/documentation/subdomains-api), which returns up to 100 subdomain records per page, including historical names the provider has since seen go inactive. Pagination uses the `page` number and stops at the response's `total_pages` or on an empty page; a page whose `current_page` differs from the requested page is reported as `invalid-response`, not as the end of the results. `-l` counts returned records and also caps logical page requests at the number of full 100-record pages it needs, so `-l 500` permits at most five logical page requests. A run that stops with records or pages left unread because of `-l` is saved as `completed/result-limit`. Pages are not guaranteed to be full, so if the request cap is reached before `-l` records have been read, the run is saved as `partial/request-limit`. `-l 0` follows every page. The adapter does not retry pages, although aiohttp may resend an idempotent request. See [Credit Usage](https://whoisfreaks.com/documentation/credit-usage#subdomains-lookup-api) for provider billing. The transport rejects redirects and reports oversized JSON as `partial/response-limit`. Requests per minute depend on the plan. A `429` is saved as `partial/http-429` when earlier pages returned hostnames, which are kept, and as `rate-limited/http-429` when none were returned. See [API Rate Limiting](https://whoisfreaks.com/documentation/api-rate-limiting) for current limits. |

## Proxies

Edit `~/.theHarvester/proxies.yaml` using `host:port` entries:

```yaml
http:
  - 127.0.0.1:8080
socks5:
  - 127.0.0.1:9050
```

Enable configured proxies with `-p`:

Network activity: provider-facing passive lookup through a configured proxy.

```bash
uv run theHarvester -d example.com -b crtsh -p
```

A proxy does not make an assessment anonymous and does not change the authorization boundary. `--proxies` applies to
supported HTTP(S) provider and target requests, which fail closed with `proxy-unavailable` instead of falling back to
direct HTTP(S) when no configured proxy is available. DNS queries independently use the operator-selected recursive
resolver addresses and may run alongside proxied HTTP(S); the resolver and local network can therefore observe that
DNS traffic. A configured proxy transport failure is recorded as `transport-error`.

## API protection

Every `/api/v1/*` route requires a server-side key:

```bash
export THEHARVESTER_API_KEY='replace-with-a-long-random-value'
uv run harvestview
```

API clients send the same value in the `X-API-Key` header. HarvestView receives a derived HttpOnly browser cookie when it is opened locally, so the key is never entered into or stored by the web app. Provider credentials remain in `api-keys.yaml` and cannot be supplied through an API request.
