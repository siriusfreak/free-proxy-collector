# free-proxy-collector

[Русская версия](README.ru.md)

free-proxy-collector gathers free public HTTP and SOCKS5 proxies from public lists, checks
them, and hands them out. It has two modes:

- **one-shot command**: `free-proxy-collector --config config.yaml` reads the lists, checks
  every proxy with one request to a target URL, and writes `res.json`;
- **service** (`free-proxy-collector serve`): keeps a pool of proxies and checks it all the time:
  whether they are proxies at all, and whether each site a caller registers lets them through.
  It hands out one proxy per request over an HTTP API (or as a plain HTTP proxy, the
  gateway) and learns from what callers report. The service does the rotation, so callers do
  not keep a list of their own. A typical caller is a price collector (a flight-price
  collector, for example) that sends each request through a different address and reports
  whether the site answered with its data.

Why check per site: of about 15,000 addresses in the public lists only about 5% answer at all.
Of the live ones a strict site lets through only 4-22%, and the ones it lets through wear out
after a few dozen requests (measured December 2026). "Alive" is not the same as "usable for this
site". So for every site the service sends that site's real request (the *probe*) through each
live proxy and checks that the answer holds the site's data.

> Free public proxies are run by strangers. Never send credentials, cookies or anything
> private through them: the service checks TLS strictly, but a proxy still sees which hosts
> you talk to, and plain-HTTP traffic in full.

## Contents

- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [API summary](#api-summary)
- [Configuration](#configuration)
- [Sources and their terms](#sources-and-their-terms)
- [Captcha collectors (opt-in)](#captcha-collectors-opt-in)
- [Running it safely](#running-it-safely)
- [One-shot command](#one-shot-command)
- [Building and developing](#building-and-developing)
- [License](#license)

## Quick start

### Docker

```bash
git clone https://github.com/siriusfreak/free-proxy-collector.git
cd free-proxy-collector
docker build -t free-proxy-collector .          # the "static" image: 16 MB, no browser

export FPC_API_TOKEN="$(openssl rand -hex 24)"
docker run --rm --name fpc \
  -p 127.0.0.1:8080:8080 -p 127.0.0.1:3128:3128 \
  -e FPC_API_TOKEN -e FPC_LISTEN=:8080 -e FPC_GATEWAY_LISTEN=:3128 \
  -e FPC_STATE_FILE=/data/state.json -v fpc-data:/data \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  free-proxy-collector
```

The first liveness round over all candidates takes about ten minutes. Then:

```bash
curl -s http://127.0.0.1:8080/healthz                       # {"alive":640,"ready":true}
curl -s -H "Authorization: Bearer $FPC_API_TOKEN" "http://127.0.0.1:8080/v1/proxy"
curl -x http://127.0.0.1:3128 https://api.ipify.org          # through the gateway: a stranger's address
```

### Docker Compose

[docker-compose.yml](docker-compose.yml) runs the same with a volume for the state, a read-only
root filesystem and the ports bound to loopback:

```bash
echo "FPC_API_TOKEN=$(openssl rand -hex 24)" > .env
docker compose up -d --build
docker compose logs -f
```

With `FPC_TARGET=full` and `FPC_RUCAPTCHA_KEY` in `.env` the same file builds the `full` image
with Chromium and turns the [captcha collectors](#captcha-collectors-opt-in) on.

### From source

Go 1.26 or newer:

```bash
make build                   # bin/free-proxy-collector
make run-local               # API on 127.0.0.1:18080, gateway on 127.0.0.1:13128, state in .local/
```

On a loopback address the API needs no token.

## How it works

1. **Candidates.** Eleven built-in text lists, about 28,000 addresses (December 2026), each
   read at its own interval ([docs/SOURCES.md](docs/SOURCES.md)); optionally a file in the
   `res.json` format (`FPC_FILE`) and the [captcha collectors](#captcha-collectors-opt-in).
   Only public unicast IPv4 addresses with a port become candidates: private, loopback,
   link-local, CGNAT, multicast, reserved and documentation ranges are dropped before
   anything is dialled (see [Running it safely](#running-it-safely)). Kinds `http` (CONNECT)
   and `socks5`; socks4 is skipped. Under the cap (`FPC_MAX_CANDIDATES`) dead candidates give
   their place to untried addresses at every reading, and an address that no list has named
   for three readings of the slowest list and that is not alive is forgotten.
2. **Liveness.** One HTTPS request through the candidate to `https://api.ipify.org` with
   strict TLS verification: alive if the answer is 200 with an IP address. That address is the
   proxy's exit, and candidates with the same exit count as one proxy. Live proxies are
   checked every 5 minutes; dead ones less and less often.
3. **Sites.** A caller registers a site: a name, a probe (method, an `https://` URL on a
   public host, headers, body, timeout) and rules: which statuses and substrings mean "the
   site's data" and which mean "refused" (403, 429, a bot page, a redirect to one). A
   validation pass sends the probe through every live proxy the site has not judged yet and
   marks it accepted, refused or failed. The empty site name `""` means "any live proxy", with
   no probe.
4. **Scores.** Per proxy and site: successes, failures, refusals, failures in a row, the last
   success, latency. One refusal or two failures in a row take the proxy out for that site
   until a later pass tries it again. Callers' reports move the scores exactly as the
   service's own probes do.
5. **Leases.** The best of the usable proxies, with some randomness among the top few, at most
   `per_proxy_hour` times an hour per proxy, keeping the site's `pace_ms` (the least time
   between two leases of the site over all callers). When nothing can be handed out the answer
   is `503` with `Retry-After`.
6. **State** (candidates, sites, scores) is written to `FPC_STATE_FILE` every minute and on
   shutdown, so a restarted service works at once instead of warming up for ten minutes.

## API summary

The full reference of every path and field is [docs/API.md](docs/API.md). With `FPC_API_TOKEN`
set, every `/v1/...` call needs `Authorization: Bearer <token>`. More examples:
[examples/curl.sh](examples/curl.sh) and a small Go client of lease and report,
[examples/client](examples/client/main.go).

| Call | What it does |
|---|---|
| `PUT /v1/sites/{site}` | register a site (probe and rules) or replace its settings; idempotent |
| `GET /v1/sites`, `GET /v1/sites/{site}`, `DELETE /v1/sites/{site}` | list, read, remove sites |
| `GET /v1/proxy?site=S&wait_ms=5000&exclude=a,b` | lease one proxy for the site |
| `POST /v1/report` | tell how a request through a leased proxy went: `ok`, `refused`, `failed` |
| `GET /v1/proxies?site=S&limit=50&format=json\|res\|txt` | the best usable proxies right now, without a lease |
| `GET /v1/stats` | candidates, live proxies, sources, sites, gateway |
| `GET /healthz`, `GET /metrics` | readiness and Prometheus metrics, no token |

```bash
API=http://127.0.0.1:8080
AUTH="Authorization: Bearer $FPC_API_TOKEN"

# Register a site: its probe, and what counts as its data and as a refusal
curl -s -X PUT -H "$AUTH" $API/v1/sites/shop -d '{
  "probe":  {"url": "https://api.shop.example/v1/catalog?lang=en", "headers": {"Accept": "application/json"}},
  "accept": {"statuses": [200], "contains": ["items"]},
  "refuse": {"statuses": [403, 429]},
  "pace_ms": 2000
}'

# Lease a proxy for it (wait up to 5 s for the site's pace)
curl -s -H "$AUTH" "$API/v1/proxy?site=shop&wait_ms=5000"
# {"lease":"…","site":"shop","scheme":"http","addr":"1.2.3.4:8080","url":"http://1.2.3.4:8080",
#  "dial":"1.2.3.4:8080","exit_ip":"1.2.3.4","latency_ms":2400,"expires_in_s":120}

# Report how it went
curl -s -X POST -H "$AUTH" $API/v1/report -d '{"lease":"…","outcome":"refused","status":403}'
```

Connect to `dial`, not `addr`: they differ when `FPC_NAT64_PREFIX` is set (an IPv6-only network).
`scheme` says whether to speak HTTP CONNECT or SOCKS5 to it.

**The gateway.** With `FPC_GATEWAY_LISTEN` the service is also a plain HTTP proxy (only
`CONNECT` to ports 443 and 80) for programs that can only take a proxy URL. The site goes into the
user name as `site-<name>` (any password); without one, any live proxy. When the chosen proxy
does not connect, the gateway tries two more. A refusal inside TLS is invisible to it: report it
yourself with the lease id from the `X-Fpc-Lease` header of the CONNECT answer.

```bash
curl -x http://site-shop:x@127.0.0.1:3128 https://api.shop.example/v1/catalog
```

**Programs that read `res.json`**: `GET /v1/proxies?site=<site>&limit=200&format=res` returns
exactly the format of the one-shot command's file.

## Configuration

`serve` is configured by environment variables only. A wrong value stops the process with a
message that names the variable.

| Variable | Default | Meaning |
|---|---|---|
| `FPC_LISTEN` | `:8080` (`[::]:8080` in the images) | address of the API |
| `FPC_GATEWAY_LISTEN` | empty (off) | address of the gateway, for example `[::]:3128` |
| `FPC_API_TOKEN` | empty | bearer token for `/v1/...`. Without it the service starts only when `FPC_LISTEN` is a loopback address or `FPC_ALLOW_NO_TOKEN=true` |
| `FPC_ALLOW_NO_TOKEN` | `false` | `true`: an open API without a token on any address (deliberately) |
| `FPC_STATE_FILE` | empty (keep nothing) | state file, for example `/data/state.json`; its directory must be writable or the start fails |
| `FPC_LISTS` | the eleven built-in lists | comma-separated URLs; `socks5=URL` sets the kind; `none` for no lists. A URL of the built-in set keeps its name, kind and interval |
| `FPC_LISTS_INTERVAL` | `30m` | how often lists without an interval of their own, and `FPC_FILE`, are read again |
| `FPC_FILE` | empty | a `res.json` file read together with the lists |
| `FPC_MAX_CANDIDATES` | `100000` | cap on candidates; under it dead ones give way to untried ones at every reading; `0` = no cap. Every list is read up to 4 MB and 100,000 lines, from public addresses only (a list on a host of your own network is refused, its redirects too) |
| `FPC_LIVENESS_URL` | `https://api.ipify.org` | an `https://` page that answers with the caller's IP address |
| `FPC_LIVENESS_CONCURRENCY` | `150` | liveness checks at once |
| `FPC_VALIDATE_CONCURRENCY` | `30` | probes at once per site (120 over all sites) |
| `FPC_LIVE_INTERVAL` | `5m` | how often a live proxy is checked |
| `FPC_DEAD_INTERVAL` | `2h` | how often a dead one is checked (it grows) |
| `FPC_NAT64_PREFIX` | empty | an IPv6 /96 such as `64:ff9b::/96`: the service reaches IPv4 proxies through it and puts the mapped address into `dial`, for IPv6-only networks |
| `FPC_DENY` | empty | more IPv4 ranges never to connect to, comma-separated (for example your own public addresses) |
| `FPC_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `FPC_LOG_FORMAT` | `json` | `json` or `console` |
| `FPC_RUCAPTCHA_KEY` | empty (off) | ruCaptcha API key: turns the captcha collectors on. Never logged |
| `FPC_CAPTCHA_COLLECTORS` | `free-proxy-cz` | which: `free-proxy-cz`, `free-proxy-lists-net`, or `none` |
| `FPC_CAPTCHA_INTERVAL` | `6h` | how often the captcha collectors run (every run may cost money) |
| `FPC_CAPTCHA_DAILY` | `20` | captcha solves in any 24 hours over all collectors; `0` = none. Kept across restarts in `<FPC_STATE_FILE>.captcha` |
| `FPC_CAPTCHA_MAX_PAGES` | `5` | pages per run of one collector |
| `FPC_CHROME_PATH` | searched | Chrome or Chromium; otherwise looked up in `PATH` and the usual places. Not found: the captcha collectors are listed as unavailable |
| `FPC_CHROME_NO_SANDBOX` | `false` | `true`: Chrome without its own sandbox (needed in a container without user namespaces; set in the `full` image) |

`serve --config config.yaml` also reads the captcha collectors, their settings, the key and
`ruCaptcha.rateLimit` and `timeOut` from the one-shot command's YAML; `FPC_RUCAPTCHA_KEY` wins
over the file.

At start the service adds up the files it may hold open (liveness checks, probes, gateway
tunnels, API connections) and compares that with the open-file limit; with a lower limit it
lowers the liveness concurrency and logs a warning.

## Sources and their terms

The built-in lists are plain-text `ip:port` files published by others, read over HTTPS
without a key: TheSpeedX/PROXY-List, monosans/proxy-list, proxifly/free-proxy-list,
VMHeaven.io, KangProxy and openproxylist.xyz. [docs/SOURCES.md](docs/SOURCES.md) lists every URL,
its read interval, its licence or stated terms (several state none), the measurement that chose
them and the 40-odd lists that were measured and left out.

- The lists are read a few times an hour at most, with a `User-Agent` of their own, and every
  reading is bounded in size. Keep the intervals at least as long if you change them.
- The proxies themselves are run by unknown parties, often without knowing it (misconfigured
  servers, compromised devices). Using them can be against the law or against the terms of the
  sites you visit in your jurisdiction. You are responsible for how you use them.
- Respect the terms of the sites you register as probes: the service sends the probe through
  many proxies, so keep `pace_ms`, `per_proxy_hour` and `revalidate_s` at levels the site would
  accept from one visitor.

## Captcha collectors (opt-in)

Two more sources, `free-proxy-cz` (free-proxy.cz) and `free-proxy-lists-net`
(freeproxylists.net), are proxy-list sites behind a reCAPTCHA. They are **off by default**. They
run only when you set a key of [ruCaptcha](https://rucaptcha.com), a paid human-and-machine
captcha-solving service, and they need Chrome (the `full` image):

```bash
docker build --target full -t free-proxy-collector:full .   # Debian slim + Chromium, about 860 MB
docker run ... -e FPC_RUCAPTCHA_KEY --tmpfs /tmp:size=256m free-proxy-collector:full
```

- They run in a loop of their own every `FPC_CAPTCHA_INTERVAL` (6 h), one at a time, at most
  `FPC_CAPTCHA_DAILY` (20) solves in any 24 hours, at most `FPC_CAPTCHA_MAX_PAGES` (5) pages a
  run. A slow or failed run never holds the lists up; a wrong key or an empty balance turns them
  off for a day.
- The key travels only in the JSON body of a POST over TLS to `api.rucaptcha.com`, and it never
  appears in a log line or an error. A redirect of the API is never followed (a 307 would send
  the body, key included, wherever it points).
- Every request of the browser goes through a small proxy inside the service that resolves the
  names itself and allows public IPv4 addresses on ports 80 and 443 only, the same rule as for
  every other connection. QUIC and WebRTC are off.
- Status: `/v1/stats` (`sources[].captcha`: runs, solves, money spent, budget left, balance)
  and the `fpc_captcha_*` metrics.

**Your responsibility.** Solving a captcha with a third-party service may be against a site's
terms. If you turn this feature on, it is your decision and your responsibility: read and respect
the terms of free-proxy.cz and freeproxylists.net, keep the budget and the interval low, and
turn it off if a site asks you to. The solver is used only on these two proxy-list sites and
nowhere else: the service never solves a captcha or a JavaScript challenge on a site that a
caller registers. A challenge there counts as a refusal, and the proxy is retired for that site.
Do not change that.

## Running it safely

- **Token.** Set `FPC_API_TOKEN` (32 random bytes or more) whenever the API listens beyond
  loopback. Without one anyone who reaches the port can register sites (each one a probe through
  hundreds of proxies), delete them or report proxies as refused. The service refuses to start
  without a token on a non-loopback address unless `FPC_ALLOW_NO_TOKEN=true`. `/healthz` and
  `/metrics` need no token and tell nothing private.
- **The gateway has no authentication.** Anyone who reaches its port can use it as an
  open proxy into the public internet. Bind it to loopback or to a private network, and never
  publish it.
- **The public-address rule.** The proxy lists are files that anyone can edit. Inside your
  network a private address is not a dead proxy: it is one of your hosts, and a list that names
  one would make the service knock on it. So the service connects only to public unicast IPv4
  addresses (checked when an address is read and again right before every connection), probe
  URLs and gateway targets must be public names or public IPv4 addresses on the allowed ports
  (no `localhost`, `.local`, `.lan`, `.internal`, `.svc`, numeric forms like `0x7f.1`), and
  their names are resolved by the proxy, not by the service (the browser of the captcha
  collectors is the exception: its guard resolves the names itself and checks every address). Add your own public addresses and
  anything else you want kept out with `FPC_DENY`. This rule lives in
  [internal/netguard](internal/netguard/netguard.go); every new source must keep it.
- **Network policy.** Give the service egress to the public internet only, and deny your
  private ranges and cloud metadata addresses at the network level too (a Kubernetes
  NetworkPolicy, a firewall). Ingress: the API port from the callers only, the gateway port
  from the callers only, `/metrics` from your monitoring.
- **Container.** Both images run as user 65532 without a shell. They work with a read-only
  root filesystem, no capabilities and `no-new-privileges`; only `/data` (the state file) and
  `/tmp` need to be writable. Give the `full` image a memory limit with room for Chrome
  (about 600 MB during a captcha run) and a `tmpfs` or `emptyDir` on `/tmp`.
- **Secrets.** Pass `FPC_API_TOKEN` and `FPC_RUCAPTCHA_KEY` from a secret store, not from a
  file in the repository. `config.yaml` is ignored by git and by the Docker build for this
  reason.

## One-shot command

```bash
cp config/config.yaml.example config/config.yaml   # edit: lists, check target, output
free-proxy-collector --config config/config.yaml   # writes res.json
```

`res.json` is a JSON array:
`[{"ip":"1.2.3.4","port":8080,"type":"http","url":"http://1.2.3.4:8080","anonymousLevel":"transparent","country":""}]`.
The captcha collectors work here too when the YAML has a ruCaptcha key and Chrome is installed.

## Building and developing

```bash
make test                    # go vet, go test -race (no network needed), gofmt
make scan                    # the scan for private names and secrets that CI runs
make docker                  # both image targets, local only
make image REGISTRY=registry.example.com TAG=1.0.0        # build linux/amd64 and push
make image-full REGISTRY=registry.example.com TAG=1.0.0   # the same with Chromium: …:1.0.0-full
```

Live tests against the captcha site run only on request:
`FPC_LIVE=dry go test -run TestLiveDryFreeProxyCZ -v ./internal/service/` stops at the captcha
and costs nothing; `FPC_LIVE=1 FPC_LIVE_CONFIG=config/config.yaml go test -run TestLiveFreeProxyCZ -v ./internal/service/`
spends up to 3 solves.

Code map:

- `cmd/`: the one-shot command and `serve`;
- `internal/service`: configuration, API, metrics, gateway, sources, captcha collectors and
  the browser's guard proxy, start and stop;
- `internal/pool`: candidates, liveness, validation passes, scores, leases, reports, state;
- `internal/wire`: one request or tunnel through an HTTP CONNECT or SOCKS5 proxy, strict TLS, NAT64;
- `internal/netguard`: which addresses are public, NAT64 mapping, allowed gateway targets;
- `internal/proxytest`, `internal/wire/wiretest`: an internet inside the test process (sites,
  CONNECT and SOCKS5 proxies), so that no test needs the network;
- `internal/collection`, `internal/check`, `pkg/`: the list readers, the captcha collectors'
  navigators and parsers, the one-shot check, the logger, the ruCaptcha client.

See [CONTRIBUTING.md](CONTRIBUTING.md) to contribute and [SECURITY.md](SECURITY.md) to report a
vulnerability. Changes are in [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE), copyright Sirius Ivliev. The Go modules it is built with are under MIT,
BSD-3-Clause, ISC and Apache-2.0 licences (see `go.mod`); the lists it reads are not part of
it and have terms of their own ([docs/SOURCES.md](docs/SOURCES.md)).
