# free-proxy-collector service API

`free-proxy-collector serve` keeps a pool of free public proxies and hands them out one at a
time. It reads the public lists, checks which addresses are proxies at all (liveness), checks
for every registered *site* which of those the site accepts (validation passes with the site's
own probe), and picks the proxy for every request from scores that the callers' reports keep
moving. Callers never keep a list of their own: they take a lease, send their request through
the proxy, and report how it went.

Everything below is HTTP/1.1 with JSON bodies (`Content-Type: application/json`) unless said
otherwise. Times are RFC 3339 in UTC. Durations carry their unit in the name (`_ms`, `_s`).

- Listener: `FPC_LISTEN` (default `:8080`, all addresses, IPv6 included).
- Authentication: when `FPC_API_TOKEN` is set, every `/v1/...` call needs
  `Authorization: Bearer <token>`; otherwise `401 {"error":"unauthorized"}`.
  `/healthz` and `/metrics` never need it. The service refuses to start without a token when
  `FPC_LISTEN` is not a loopback address, unless `FPC_ALLOW_NO_TOKEN=true` asks for an open API:
  a Secret that lacks the key must not turn into an API anyone on the network can change.
- `HEAD` is answered like `GET` everywhere except `GET /v1/proxy`, which has side effects (a
  pace slot, a use of the proxy's hour) and answers `HEAD` with `405`.
- Errors are `{"error":"<code>","detail":"<text>"}`, sometimes with more fields (below).
  Codes: `unauthorized` (401), `bad_request` (400, also `field`), `unknown_site`, `unknown_lease`,
  `unknown_proxy`, `not_found` (404), `method_not_allowed` (405), `too_many_sites` (409),
  `too_large` (413), `no_proxy`, `pace`, `validating`, `shutting_down` (503).

## Sites

A site is a name the caller chooses (`shop`): 1 to 64 characters of `a-z`, `0-9`, `.`, `_`,
`-`, starting with a letter or a digit. The empty name `""` is the built-in site "any live
proxy": it has no probe, the liveness check is its judge, and it cannot be registered or
deleted. Sites are kept in the state file across restarts.

### PUT /v1/sites/{site}

Registers a site or replaces its settings. Body (every field but `probe.url` may be left out):

```json
{
  "probe": {
    "method": "GET",
    "url": "https://api.shop.example/v1/catalog?lang=en",
    "headers": {"Accept": "application/json", "Origin": "https://shop.example", "Referer": "https://shop.example/"},
    "body": "",
    "timeout_ms": 15000
  },
  "accept": {"statuses": [200], "contains": ["items"]},
  "refuse": {"statuses": [403, 429], "contains": [], "location": ["/blocked"]},
  "pace_ms": 0,
  "per_proxy_hour": 20,
  "min_usable": 15,
  "revalidate_s": 1800,
  "refused_rest_s": 21600
}
```

| Field | Default | Meaning |
|---|---|---|
| `probe.method` | `GET` | `GET`, `HEAD` or `POST` |
| `probe.url` | required | `https://` only, port 443 (default) or 8443; the host is a public name or a public IPv4 address by the gateway's rule (no single-label or local names such as `localhost`, `.internal`, `.local`, `.lan`, no numeric forms such as `0x7f.1` or `2130706433`, nothing in `FPC_DENY`); no credentials, no fragment; up to 4096 bytes. A pass sends the probe through hundreds of strangers' proxies, so it must not ask them for their own network |
| `probe.headers` | `{}` | up to 32; connection headers (`Host`, `Connection`, `Proxy-*`, `Content-Length`, `Transfer-Encoding`, ...) are refused. A `User-Agent` of a current desktop Chrome is sent when none is given |
| `probe.body` | `""` | POST only, up to 64 KiB |
| `probe.timeout_ms` | 15000 | 1000 to 60000; covers connect, TLS, the answer and its body |
| `accept.statuses` | `[]` | statuses that count as the site's data; empty = any 2xx |
| `accept.contains` | `[]` | substrings that must **all** be in the body (up to 16, each up to 512 bytes) |
| `refuse.statuses` | `[]` | statuses that mean the site turned the address away (403, 429); must not overlap `accept.statuses` |
| `refuse.contains` | `[]` | substrings **any** of which in the body means refusal |
| `refuse.location` | `[]` | substrings any of which in the `Location` of a 3xx means refusal |
| `pace_ms` | 0 | least time between two leases of this site over all callers together; 0 = none; up to 600000 |
| `per_proxy_hour` | 20 | leases of one proxy per hour for this site |
| `min_usable` | 15 | fewer usable proxies than this starts a validation pass (not sooner than 15 s after the last one) |
| `revalidate_s` | 1800 | a pass starts this long after the last one at the latest; 60 to 604800 |
| `refused_rest_s` | 21600 | a refused proxy is probed again only after this rest; 60 to 604800 |

How a probe's answer is judged, in this order: a status in `refuse.statuses`, a 3xx whose
`Location` holds a `refuse.location` substring, or a body holding a `refuse.contains` substring
is **refused**; otherwise the status must be accepted (`accept.statuses`, or 2xx) and the body
must hold every `accept.contains` substring to be **accepted**; anything else (no answer, TLS
that does not verify, another status, a body without the data, a body that breaks off) is
**failed**. Redirects are never followed. Bodies are read up to 16 MiB.

Replacing a site with the same probe and rules keeps everything learnt; new limits take effect
at once. A different probe, `accept` or `refuse` voids what the site made of every proxy and
the proxies are judged again (the leases of the last hour still count against the hourly cap).

The body may also hold the fields of the answer (`site`, `numbers`, `created_at`,
`updated_at`), which are ignored, so an answer can be sent back as it is; a `site` that differs
from the path is a `400`. Unknown fields are a `400` (a typo must not turn into a default).
Bodies over 256 KiB are a `413`. At most 64 sites: a new one beyond that is `409 too_many_sites`.

Answer: `201` for a new site, `200` for a replaced one, with the site:

```json
{
  "site": "shop",
  "probe": {"method": "GET", "url": "https://...", "headers": {"Accept": "application/json"}, "body": "", "timeout_ms": 15000},
  "accept": {"statuses": [200], "contains": ["items"]},
  "refuse": {"statuses": [403, 429], "contains": [], "location": []},
  "pace_ms": 0,
  "per_proxy_hour": 20,
  "min_usable": 15,
  "revalidate_s": 1800,
  "refused_rest_s": 21600,
  "created_at": "2026-12-27T10:00:00Z",
  "updated_at": "2026-12-27T10:00:00Z",
  "numbers": {
    "usable": 12,
    "available": 11,
    "retired": 40,
    "refused": 31,
    "failed": 9,
    "unjudged": 3,
    "validating": true,
    "pass": {"done": 20, "total": 55},
    "leases_last_hour": 17,
    "reports_last_hour": {"ok": 12, "refused": 2, "failed": 1},
    "pass_rate_last_hour": 0.8,
    "last_validation": {
      "started_at": "2026-12-27T09:30:00Z",
      "finished_at": "2026-12-27T09:31:10Z",
      "probed": 60, "accepted": 11, "refused": 40, "failed": 9, "usable": 11
    }
  }
}
```

`numbers` (counted once per exit address, and only for proxies that pass their liveness check):

| Field | Meaning |
|---|---|
| `usable` | accepted by the site and not retired |
| `available` | usable and below `per_proxy_hour` right now |
| `retired` | `refused` + `failed`: out until a pass tries them again |
| `unjudged` | live proxies the site has not judged yet: the next pass probes them |
| `validating` | a pass is running; `pass` then says how far it is |
| `leases_last_hour` | leases handed out for the site in the last 60 minutes |
| `reports_last_hour` | outcomes reported by callers (and the gateway) in the last 60 minutes |
| `pass_rate_last_hour` | `ok` share of those reports; `null` without reports |
| `last_validation` | the last pass that ran to its end; `null` before the first |

### GET /v1/sites

`200 {"sites":[<site>, ...]}`, sorted by name, each as in the answer of PUT. The built-in site is
not in this list (it is in `/v1/stats`).

### GET /v1/sites/{site}

`200 <site>`, or `404 unknown_site`.

### DELETE /v1/sites/{site}

Removes the site and everything learnt for it. `204`, or `404 unknown_site`. Callers waiting in
`GET /v1/proxy` for that site get `404`.

## Leases

### GET /v1/proxy?site=S&wait_ms=5000&exclude=addr1,addr2

Hands out one proxy for the site.

| Parameter | Default | Meaning |
|---|---|---|
| `site` | `""` | a registered site, or empty for any live proxy |
| `wait_ms` | 5000 | how long to wait for the site's pace and for a proxy to turn up; 0 to 60000 |
| `exclude` | | comma-separated proxies not to hand out, as `ip:port` or as URLs (`socks5://ip:port`); a proxy with the same exit address as an excluded one is left out too |

The choice: among the site's usable proxies that are below their hourly cap and not excluded,
the best few by score (share of successes, latency, recent failures, how much of its hour it has
used), one of them at random with the best weighted most. The site's `pace_ms` is kept by
waiting: callers are served in the order they came, and one whose turn would come after its
`wait_ms` is told at once.

Answer `200`:

```json
{
  "lease": "q0n3Xc2lW7kq0bq0-0x2Qg",
  "site": "shop",
  "scheme": "http",
  "addr": "1.2.3.4:8080",
  "url": "http://1.2.3.4:8080",
  "dial": "1.2.3.4:8080",
  "exit_ip": "5.6.7.8",
  "latency_ms": 2400,
  "expires_in_s": 120
}
```

| Field | Meaning |
|---|---|
| `lease` | opaque id for `POST /v1/report` |
| `scheme` | `http` (speak CONNECT to it; the tunnel carries TLS to the site) or `socks5` (no authentication) |
| `addr` | the proxy's own `ip:port` |
| `url` | `scheme://addr`, as `HTTPS_PROXY` or `curl -x` take it |
| `dial` | the address to connect to: `addr`, or with `FPC_NAT64_PREFIX` set the IPv4 address mapped into that /96 as an IPv6 literal with the port (`[64:ff9b::102:304]:8080`), for callers in an IPv6-only network |
| `exit_ip` | the address the site will see (from the liveness check) |
| `latency_ms` | moving average of the proxy's answers for this site (its liveness latency before it has any) |
| `expires_in_s` | the lease can be reported for this long |

Errors:

- `404 {"error":"unknown_site"}`.
- `503` with a `Retry-After` header (seconds) and
  `{"error":"no_proxy"|"pace"|"validating","detail":"...","usable":N,"retry_after_ms":M}`:
  - `validating`: nothing usable yet, but the service is still looking (first liveness round not
    finished, or a pass is running or due);
  - `no_proxy`: nothing usable that is free right now (all retired, at their hourly cap, or
    excluded); `retry_after_ms` is when asking again makes sense: the earlier of the moment the
    first proxy leaves its hourly cap and the moment the site's next validation pass may have
    answers (below `min_usable` a pass may start 15 s after the last one and answers within the
    probe's timeout; otherwise `revalidate_s` after the last one), between 5 s and 5 minutes. A
    lease with `wait_ms` waits only for a proxy that leaves its cap within the wait;
  - `pace`: the site's next free moment is further away than `wait_ms`.
- `503 {"error":"shutting_down"}` while the service stops.
- `400` for a `wait_ms` that is not a number in range.

### POST /v1/report

```json
{"lease": "q0n3Xc2lW7kq0bq0-0x2Qg", "outcome": "refused", "latency_ms": 2400, "status": 403}
```

or, without a lease (for example after it expired, or for a proxy taken from `/v1/proxies`):

```json
{"site": "shop", "addr": "1.2.3.4:8080", "scheme": "http", "outcome": "ok", "latency_ms": 2400, "status": 200}
```

| Field | Meaning |
|---|---|
| `outcome` | required: `ok` (the answer held the site's data), `refused` (the site turned the address away: 403, 429, a bot page), `failed` (no answer, a broken one, or not the site's) |
| `latency_ms` | of the request, optional, 0 to 600000; moves the proxy's latency for the site on `ok` |
| `status` | the HTTP status seen, optional, 100 to 599, kept as `last_status` |
| `lease` | the lease used; it is reported once and forgotten |
| `site`, `addr`, `scheme` | without a lease: the pair to score; `addr` is `ip:port` or a URL; `scheme` narrows a bare address known as both kinds |

A report moves the scores exactly as the service's own probes do: one `refused` or two
`failed` in a row retire the proxy for the site until a later pass tries it again (a refused
one only after `refused_rest_s`); an `ok` clears the failures. An `ok` from a caller never lifts
a refusal: only the service's own probe after the rest does. A reported failure also brings the
proxy's liveness check forward. A lease that is never reported changes nothing.

Answer `204`. Errors: `400` (no outcome, unknown outcome, neither lease nor addr),
`404 unknown_lease` (unknown, expired or already reported), `404 unknown_site`,
`404 unknown_proxy` (no candidate with that address).

## Lists

### GET /v1/proxies?site=S&limit=50&format=json|res|txt

The usable proxies of the site right now, best first; those at their hourly cap come last.
`site` as in `/v1/proxy` (default `""`), `limit` 0 to 10000 (default 50, 0 = all),
`format` default `json`. Taking a list is not a lease: nothing is counted against the hourly
cap, and reports go without a lease. `404 unknown_site`, `400` for an unknown format.

`format=json`:

```json
{
  "site": "shop",
  "count": 1,
  "proxies": [
    {
      "scheme": "http",
      "addr": "1.2.3.4:8080",
      "url": "http://1.2.3.4:8080",
      "dial": "1.2.3.4:8080",
      "exit_ip": "5.6.7.8",
      "score": 0.21,
      "latency_ms": 2400,
      "successes": 3,
      "failures": 0,
      "refusals": 0,
      "strikes": 0,
      "last_success": "2026-12-27T09:31:00Z",
      "last_status": 200,
      "leases_last_hour": 4,
      "capped": false
    }
  ]
}
```

`last_success` is `null` before the first success; `last_status` is left out when not known;
`strikes` are failures in a row (the second retires it).

`format=res`: exactly the shape of the one-shot command's `res.json` (a JSON array,
`Content-Type: application/json`), for programs that read that file today:

```json
[{"ip":"1.2.3.4","port":8080,"type":"http","url":"http://1.2.3.4:8080","anonymousLevel":"transparent","country":""}]
```

`format=txt`: `text/plain`, one `scheme://ip:port` per line.

## State

### GET /v1/stats

```json
{
  "ready": true,
  "started_at": "2026-12-27T09:00:00Z",
  "ready_at": "2026-12-27T09:09:40Z",
  "candidates": 14980,
  "alive": 640,
  "exits": 610,
  "unchecked": 0,
  "outside": 0,
  "checking": 150,
  "blackout": false,
  "lists_read_at": "2026-12-27T09:30:00Z",
  "sources": [
    {"name": "github-monosans-http", "kind": "list", "read_at": "2026-12-27T09:30:00Z", "listed": 3100, "new": 12, "dropped": 4,
     "back": 0, "replaced": 0, "waiting": 0},
    {"name": "free-proxy-cz", "kind": "captcha", "read_at": "2026-12-27T09:02:10Z", "listed": 32, "new": 20, "dropped": 0,
     "back": 0, "replaced": 0, "waiting": 0,
     "captcha": {"available": true, "runs": 1, "solves": 1, "failures": 0, "spent": 0.17, "budget_daily": 20,
                 "budget_left": 19, "balance": 41.2, "last_run_at": "2026-12-27T09:01:30Z",
                 "next_run_at": "2026-12-27T15:01:30Z", "refused_by_guard": 0}}
  ],
  "open_leases": 3,
  "sites": [
    {"site": "", "usable": 610, "available": 600, "...": "the numbers of the site, as in /v1/sites"},
    {"site": "shop", "usable": 12, "...": "..."}
  ],
  "gateway": {"listen": "[::]:3128", "active": 1, "tunnels": {"ok": 10, "failed": 2, "refused_by_gateway": 0}}
}
```

| Field | Meaning |
|---|---|
| `ready` | the first liveness round over everything the sources named has finished |
| `candidates` | addresses of the sources the pool checks (public IPv4 with a port, `http` or `socks5`); without a cap, or below it, every listed address |
| `outside` | only under `FPC_MAX_CANDIDATES`: listed addresses that were checked and gave their place away; they come back when their next check is due and a place is free (see "Candidates" below) |
| `alive` | answered their last liveness check |
| `exits` | distinct exit addresses of the live ones: what a site can tell apart |
| `unchecked` | never checked yet; `checking`: checks in flight |
| `blackout` | nothing answers at all: taken as this side's trouble, nothing is retired meanwhile |
| `lists_read_at` | the last reading of the sources that got at least one; `null` before |
| `sources` | the last reading of every source: `kind` is `list`, `file` or `captcha`; `dropped` were not public, of an unsupported kind (socks4) or never tried and with no place free under `FPC_MAX_CANDIDATES` (default 100000, `0` = no cap); `back` took a place again after waiting outside, `waiting` stay outside, `replaced` are dead candidates that gave their place to this source's newcomers; `error` when it could not be read, or was read only in part (over 4 MB or 100,000 lines; the part is used). A source that failed is read again after 30 s, then twice as long each time, up to its interval (`FPC_LISTS_INTERVAL`, or the list's own: [SOURCES.md](SOURCES.md)) |
| `sources[].captcha` | only for `kind` `captcha` (below): `available` is false when it cannot run here, `reason` says why (no browser, or off for a day after the solver said something only a human can fix: a wrong key, no money); `runs`, `solves`, `failures`, `spent` since start (`spent` in the solver account's currency, as its API reports the cost of each task); `budget_daily` and `budget_left` are the solves of the last 24 hours, shared by every captcha collector; `balance` the account's after the last run that solved one; `refused_by_guard` the browser's requests the guard refused |
| `sites` | the built-in site `""` first, then the registered ones by name, each with the fields of `numbers` |
| `gateway` | only when the gateway listens: tunnels open now and since start by result |

### Captcha collectors

`free-proxy-cz` (free-proxy.cz) and `free-proxy-lists-net` (freeproxylists.net) are proxy-list
sites behind a reCAPTCHA. With a ruCaptcha key (`FPC_RUCAPTCHA_KEY`, or `--config` with
`ruCaptcha.apiKey` as the one-shot command reads it) the service reads them in a headless
Chrome as sources of their own, next to the lists:

- every `FPC_CAPTCHA_INTERVAL` (6 h), in a loop of their own, one run at a time; a run that
  fails is tried again after 15 min, then twice as long each time. A run, slow or failed, never
  holds the lists up;
- at most `FPC_CAPTCHA_DAILY` (20) solves in any 24 hours across all of them, counted in
  `<FPC_STATE_FILE>.captcha` across restarts, which also keeps the time of the last run: a
  restart waits for the rest of the interval instead of paying for a run at once. A run stops
  at `FPC_CAPTCHA_MAX_PAGES` (5) pages or when the budget is spent, and keeps what it read;
- every request of the browser goes through a proxy inside the service that allows public
  IPv4 addresses only (the rule of every other connection), ports 80 and 443 only, and
  resolves the names itself;
- without a browser they are listed with `"available": false` and never run.

They are only these list sites: the service never solves a captcha or a JS challenge on a
site a caller registers; a challenge there stays a refusal.

### Candidates

Every listed address is a candidate as long as the pool is below `FPC_MAX_CANDIDATES`
(default 100,000, more than all the lists together). Under the cap the pool turns its dead
candidates over at every reading of a list, which happens every `FPC_LISTS_INTERVAL`, or at the
list's own interval ([SOURCES.md](SOURCES.md)), counted from the start of the last reading:

1. a candidate that was checked and does not answer gives its place to an address never tried:
   one that never answered after its first miss, one that worked after three misses in a row;
2. then tried addresses whose next check is due take the places of candidates whose check is
   not, and free places go to the rest in the order their checks fall due;
3. near the cap (90%) a candidate that missed three checks in a row and has not answered for
   4 hours leaves by itself before the reading;
4. an address that no source named for three readings of the slowest list (one hour to one day,
   three hours with the built-in lists; with captcha collectors at least their interval) and
   that is not alive is forgotten, inside or outside.
   A live proxy stays for as long as it answers.

Who gave a place away keeps its schedule (the state file keeps it too, `"outside": true`), so it
is checked no sooner than it would have been inside. The live candidates are never touched.

### GET /healthz

`200 {"ready":false,"alive":0}` as soon as the server listens; `ready` turns `true` once the
first liveness round has finished. No token.

### GET /metrics

Prometheus text format (version 0.0.4), no token. The built-in site has the label `site="_any"`.

| Metric | Type | Labels |
|---|---|---|
| `fpc_ready` | gauge | |
| `fpc_candidates`, `fpc_alive`, `fpc_exits`, `fpc_unchecked`, `fpc_checking`, `fpc_outside` | gauge | |
| `fpc_candidates_turnover_total` | counter | `event` = `forgotten_unlisted`, `outside_dead`, `replaced`, `readmitted` |
| `fpc_blackout` | gauge | |
| `fpc_open_leases` | gauge | |
| `fpc_lists_read_timestamp_seconds` | gauge | |
| `fpc_source_listed`, `fpc_source_new`, `fpc_source_dropped`, `fpc_source_up` | gauge | `source`, `kind` |
| `fpc_liveness_checks_total` | counter | `result` = `alive`, `dead`, `frozen` (not counted during a blackout) |
| `fpc_reports_dropped_total` | counter | failures reported during a blackout, not counted against proxies |
| `fpc_site_usable`, `fpc_site_available`, `fpc_site_unjudged` | gauge | `site` |
| `fpc_site_retired` | gauge | `site`, `reason` = `refused`, `failed` |
| `fpc_site_validating` | gauge | `site` |
| `fpc_site_leases_last_hour` | gauge | `site` |
| `fpc_site_pass_rate_last_hour` | gauge | `site` (absent without reports) |
| `fpc_site_last_validation_timestamp_seconds` | gauge | `site` |
| `fpc_site_leases_total` | counter | `site` |
| `fpc_site_reports_total` | counter | `site`, `outcome` |
| `fpc_site_probes_total` | counter | `site`, `outcome` |
| `fpc_captcha_available` | gauge | `source` |
| `fpc_captcha_runs_total`, `fpc_captcha_solves_total`, `fpc_captcha_failures_total`, `fpc_captcha_spent_total` | counter | `source` |
| `fpc_captcha_budget_daily`, `fpc_captcha_budget_left` | gauge | |
| `fpc_captcha_balance` | gauge | (absent until a run solved one) |
| `fpc_captcha_guard_refused_total` | counter | |
| `fpc_gateway_tunnels_active` | gauge | |
| `fpc_gateway_tunnels_total` | counter | `result` = `ok`, `failed`, `refused_by_gateway` |

## Gateway

With `FPC_GATEWAY_LISTEN` set (for example `[::]:3128`), the service is also a plain HTTP proxy
for programs that cannot call the API:

```
curl -x http://site-shop:x@free-proxy-collector:3128 https://api.shop.example/...
```

- Only `CONNECT host:port` with port 443 or 80. Anything else is `405`; another port is `403`.
- The site is the user name of `Proxy-Authorization: Basic` as `site-<name>` (any password);
  without the header, the built-in site `""`. A user name of another form is `407`, an unknown
  site `404`.
- The target host must be a public name or a public IPv4 address (no IPv6 literals, no
  single-label or local names such as `.lan`, `.local`, `.svc`, `.internal`): otherwise `403`.
  The upstream proxies are public IPv4 addresses only, as everywhere in the service.
- The gateway takes a lease like `GET /v1/proxy` (waiting up to 15 s for the pace), connects
  through it, and when the upstream does not connect tries up to two more proxies. Every try
  keeps the site's pace (it is the time between two requests that reach the site), and the tries
  share the one 15 s wait. The failed ones count as failures.
- The answer `200 Connection established` carries the lease in `X-Fpc-Lease`. The tunnel counts
  as a success once bytes flowed both ways, as a failure otherwise. A refusal by the site is
  invisible inside TLS: a caller that sees one reports it with `POST /v1/report` and that lease
  id: it is counted next to what the gateway counted (the same outcome is not counted twice) and
  retires the proxy as any refusal does. The lease can be reported for 2 minutes after the tunnel
  closed.
- `502` when no upstream connected, `503` with `Retry-After` when no proxy could be handed out
  (the body names `no_proxy`, `pace` or `validating`), when 512 CONNECTs are already in hand
  (those still waiting for a proxy or connecting count too), and while the service stops. Idle
  tunnels close after 2 minutes.
- A client may half-close its side after sending (HTTP/1.0, `nc -N`): the close is passed on
  through HTTP and SOCKS5 upstreams alike, and the answer still comes back.
- No token: the gateway is meant for a private network only; never publish its port.
