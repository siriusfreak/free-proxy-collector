# Sources of candidates

The built-in lists (`textlists.WellKnown`), what is known about their terms, and the measurement
that chose them. `FPC_LISTS` replaces the whole set (README, "Configuration"); a URL of the
built-in set keeps its name, kind and interval there.

Every list is a plain text file of `ip:port` lines read over HTTPS without a key, under the
bounds every list has (4 MB, 100,000 lines; a redirect from https to plain http is refused).
A list is fetched only from a public IPv4 address, resolved by the service, and a redirect only
to a host that passes the same rule: a list's server cannot send the service into the operator's
own network.
What a list names goes through the same rule as everything else (`internal/netguard`): public
unicast IPv4 with a port, nothing else is ever dialled. An "https" list names HTTP proxies that
tunnel with CONNECT, which is all the service asks of an HTTP proxy: it is an `http` list here.

## The built-in set

| Name | URL | Interval | Terms |
|---|---|---|---|
| `github-thespeedx-http`, `-socks5` | `https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/{http,socks5}.txt` | `FPC_LISTS_INTERVAL` | no licence stated |
| `github-monosans-http`, `-socks5` | `https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/{http,socks5}.txt` | `FPC_LISTS_INTERVAL` | MIT |
| `github-proxifly-http`, `-socks5` | `https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/{http,socks5}/data.txt` | `FPC_LISTS_INTERVAL` | GPL-3.0 (the repository; the lists are its output). Lines carry a scheme, `http://1.2.3.4:80` |
| `github-vmheaven-https` | `https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/main/https.txt` | 15 min | no licence stated; README: free lists, rebuilt every 15 minutes from several test servers |
| `github-vmheaven-http` | `https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/main/http.txt` | 15 min | as above |
| `github-kangproxy-https` | `https://raw.githubusercontent.com/officialputuid/KangProxy/main/https/https.txt` | 1 h | no licence stated; README: "free proxy lists, updated regularly & ready to use". Rebuilt every 2-3 hours, with pauses of days (none from 12-21 to 12-30). Part of the file has CRLF, and two lines sometimes run together (`1.2.3.4:80805.6.7.8:3128`): such a line is skipped |
| `github-kangproxy-http` | `https://raw.githubusercontent.com/officialputuid/KangProxy/main/http/http.txt` | 1 h | as above |
| `openproxylist-http` | `https://api.openproxylist.xyz/http.txt` | `FPC_LISTS_INTERVAL` | no licence; the FAQ of openproxylist.xyz: "Are there any rate-limits? No, you can send as many requests as you want. As long as you don't harm our webserver, we don't care." Rebuilt every 10 minutes (its `Last-Modified`) |

Own intervals follow how often the author rebuilds the list; a list without one is read every
`FPC_LISTS_INTERVAL` (30 minutes), as `FPC_FILE` is. An address no list named for three readings
of the slowest list (three hours with this set) and that is not alive is forgotten.

On 2026-12-30 the set named 28,406 public addresses (the six older lists alone 16,527); a run of
`serve` with it from a workstation found 1,127 usable proxies at the first look at everything, 347 of
them not in the six older lists.

## How the lists were chosen (2026-12-30)

Every candidate was fetched once. Its addresses were parsed (public IPv4, `http` or `socks5`;
socks4 is not used) and compared with the six older lists (`new`). A random sample of at most
1,000 addresses of each went into one `res.json`, and `serve` ran on it (`FPC_LISTS=none`,
`FPC_FILE`, the service's own liveness check against `https://api.ipify.org`) until it was ready,
i.e. every address had had its first look; `alive` is the share of the sample that
`/v1/proxies` then gave out. From a workstation over IPv4, not from an IPv6-only cluster behind NAT64,
which sees lower shares (about 170 alive of 16,600 in steady state); what matters is the
comparison. `est. new alive` = share of the sample alive and not in the six ×
addresses. `marginal` is the same after also leaving out everything the lists chosen before it
name (greedy, biggest first), the measure of what a list adds to the others.

A list was kept when it was reachable without a key, rebuilt within the last week, and added
about 20 or more live addresses to the rest (a sample hit stands for 5-7 addresses of a list of
5,000-7,000, so a handful of hits is noise).

| Source | Addresses | New vs the six | Sample | Alive | Est. new alive | Marginal | Kept | Why |
|---|---:|---:|---:|---:|---:|---:|---|---|
| vmheaven https | 4,785 | 2,085 | 1,000 | 21.0 % | 354 | 440 | yes | the best list measured; rebuilt every 15 min |
| KangProxy https | 7,456 | 4,809 | 1,000 | 7.6 % | 291 | 67 | yes | |
| openproxylist.xyz http | 6,123 | 2,429 | 1,000 | 5.7 % | 98 | 37 | yes | not on GitHub: the set does not depend on one host |
| vmheaven http | 4,920 | 2,109 | 1,000 | 13.5 % | 256 | 34 | yes | |
| KangProxy http | 5,170 | 4,155 | 1,000 | 4.1 % | 88 | 21 | yes | at the bar |
| databay-labs/free-proxy-list http | 6,903 | 4,965 | 1,000 | 6.2 % | 242 | 48 | no | not rebuilt since 2026-10-19 (MIT) |
| ErcinDedeoglu/proxies https | 3,098 | 2,841 | 1,000 | 2.0 % | 25 | 6 | no | last rebuilt 2026-12-22; adds little (MIT) |
| ErcinDedeoglu/proxies http, socks5 | 263,889; 185,557 | ~all | 1,000 each | 0.2 % | 0 | | no | an archive of everything ever seen, 5 MB |
| r00tee/Proxy-List https | 5,019 | 3,666 | 1,000 | 2.7 % | 60 | 0 | no | not rebuilt since 2026-08-15; every address is in KangProxy https |
| proxyspace.pro http | 4,091 | 618 | 1,000 | 7.0 % | 45 | 0 | no | every address is in openproxylist.xyz http |
| proxyspace.pro socks5 | 10,813 | 1,651 | 1,000 | 2.2 % | 11 | 11 | no | adds little |
| openproxylist.xyz https | 5,574 | 3,899 | 1,000 | 3.0 % | 11 | 11 | no | adds little |
| openproxylist.xyz socks5 | 11,244 | 2,082 | 1,000 | 2.0 % | 0 | | no | adds nothing |
| Geonode free API (JSON, 500 a page) | 4,538 | 2,088 | 1,000 | 5.8 % | 45 | 5-9 | no | adds little over the kept lists, and costs 11 requests a reading |
| ProxyScrape v4 free (JSON, all kinds) | 1,071 | 230 | 1,000 | 14.8 % | 18 | 4-6 | no | good proxies, but nearly all already named elsewhere |
| ProxyScrape v4 free (text, http / socks5) | 509; 355 | 136; 60 | all | 12.6 %; 14.9 % | 15; 1 | 0 | no | a subset of the JSON |
| elliottophellia/proxylist http (WTFPL) | 1,412 | 487 | 1,000 | 16.1 % | 65 | 0 | no | what it adds to the six is in vmheaven |
| elliottophellia/proxylist socks5 | 237 | 5 | all | 18.6 % | 0 | | no | adds nothing |
| iplocate/free-proxy-list http (MIT) | 4,344 | 4,197 | 1,000 | 1.2 % | 22 | 0-4 | no | adds little |
| iplocate/free-proxy-list socks5 | 1,270 | 991 | 1,000 | 2.3 % | 1 | | no | adds nothing |
| Anonym0usWork1221/Free-Proxies http (MIT) | 7,111 | 1,102 | 1,000 | 6.4 % | 28 | 0 | no | covered by the kept lists |
| Anonym0usWork1221/Free-Proxies socks5 | 7,890 | 238 | 1,000 | 1.7 % | 0 | | no | |
| dpangestuw/Free-Proxy http | 3,838 | 184 | 1,000 | 8.5 % | 12 | 4 | no | adds little |
| dpangestuw/Free-Proxy socks5 | 2,107 | 25 | 1,000 | 4.9 % | 0 | | no | |
| ALIILAPRO/Proxy http, socks5 (MIT) | 539; 358 | 132; 252 | all | 11.1 %; 3.6 % | 8; 0 | | no | adds little |
| KangProxy socks5 | 1,313 | 860 | 1,000 | 4.7 % | 1 | | no | adds nothing |
| vmheaven socks5 | 976 | 89 | all | 17.0 % | 5 | 1 | no | adds nothing |
| vmheaven `tls.txt` | | | | | | | no | proxies that speak TLS themselves: the service has no such scheme |
| zloi-user/hideip.me https | 8,833 | 8,828 | 1,000 | 0.0 % | 0 | | no | none alive; lines are `ip:port:Country` |
| zloi-user/hideip.me http, socks5 | 44; 501 | 12; 5 | all | 36 %; 22 % | 4; 4 | | no | adds a handful |
| sunny9577/proxy-scraper | 1,301; 169 | 0 | | | | | no | nothing new; lines are `ip:port:KIND` |
| hookzof/socks5_list | 7,957 | 0 | | | | | no | the same as proxifly socks5 |
| roosterkid/openproxylist https, socks5 | 150; 6 | 18; 0 | all | 13.3 % | 1 | | no | adds nothing |
| mmpx12/proxy-list http, https, socks5 | 130; 103; 279 | 90; 90; 0 | all | ≤ 1.5 % | 0 | | no | adds nothing; its socks5 file starts with a Cloudflare error line |
| themiralay/Proxy-List-World | 334 | 9 | all | 20.4 % | 1 | | no | adds nothing |
| vakhov/fresh-proxy-list (MIT) | 524; 6; 21 | 0; 6; 0 | all | 0 % (http) | 0 | | no | http not rebuilt since 2026-02-07 |
| fyvri/fresh-proxy-list (MIT) | 349,879; 195,339 | ~all | 1,000 each | 0.2 %; 0.1 % | 0 | | no | an archive, 6.6 MB |
| gfpcom/free-proxy-list (MIT, wiki) | 654,132; 608,864; 614,569 | ~all | 1,000 each | ≤ 0.2 % | | | no | over 16 MB, mostly host names, which are never candidates |
| MuRongPIG/Proxy-Master (GPL-3.0) | 101,604; 100,647 | ~all | 1,000 each | 0.0 % | 0 | | no | not rebuilt since 2025-06 |
| jetkai/proxy-list (MIT) | 1,801; 405 | 1,707; 255 | all/1,000 | 0.6 %; 0.2 % | 4 | | no | not rebuilt since 2023-04 |
| clarketm/proxy-list (MIT) | 400 | 0 | | | | | no | not rebuilt since 2023-03 |
| ShiftyTR/Proxy-List | 40; 279 | 0 | | | | | no | not rebuilt since 2023-08 |
| rdavydov/proxy-list (MIT) | 554; 247 | 529; 125 | all | ≤ 0.2 % | 0 | | no | not rebuilt since 2023-03 |
| prxchk/proxy-list | 58; 10 | 56; 9 | all | 0 % | 0 | | no | not rebuilt since 2024-04 |
| Zaeem20/FREE_PROXIES_LIST (MIT) | 82; 63 | 43; 39 | all | ≤ 3.7 % | 0 | | no | not rebuilt since 2026-11-14 |
| Skillter/ProxyGather | 283; 277 | 242; 186 | all | ≤ 0.7 % | 1 | | no | not rebuilt since 2026-07 |
| proxy-list.download API | 90; 90; 102 | 90; 90; 79 | all | 0 % | 0 | | no | none alive |
| spys.me `proxy.txt`, `socks.txt` | | | | | | | no | a Cloudflare challenge page instead of the list |
| openproxy.space | | | | | | | no | did not answer |

"; " separates the kinds of one source in the order named; "all" is a sample of the whole list.
Samples of every built-in list, with their quirks, are in
`internal/collection/textlists/testdata` and are read by `TestWellKnownSamples`.

To measure again: fetch the candidate, sample at most 1,000 of its addresses into a res.json
(`[{"ip":"1.2.3.4","port":8080,"type":"http"}]`), run
`FPC_LISTEN=127.0.0.1:<port> FPC_LISTS=none FPC_FILE=<file> FPC_MAX_CANDIDATES=0 ./bin/free-proxy-collector serve`,
wait for `"ready":true` on `/healthz`, and take `/v1/proxies?limit=0`.
