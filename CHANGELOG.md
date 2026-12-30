# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `serve`: the service mode. A pool of candidates from public lists, liveness checks,
  per-site validation with a probe registered by the caller, scores, leases and reports over an
  HTTP API, a CONNECT gateway, a state file, Prometheus metrics ([docs/API.md](docs/API.md)).
- Eleven built-in lists, each read at its own interval, chosen by measurement
  ([docs/SOURCES.md](docs/SOURCES.md)).
- Captcha collectors (free-proxy.cz, freeproxylists.net) as an opt-in source of `serve`, with a
  daily budget kept across restarts and a guard proxy for the browser.
- Two container images: `static` (distroless, no browser) and `full` (Debian slim, Chromium).
- The one-shot command checks proxies against a target URL (`check` in the YAML).
- The MIT licence, English and Russian READMEs, a docker-compose example, client examples,
  CONTRIBUTING, SECURITY, CI and Dependabot.

### Changed

- The ruCaptcha client uses API v2 (createTask, getTaskResult); the key travels only in the
  JSON body of a POST over TLS and never appears in an error.
- chromedp 0.16.

### Fixed

- `serve` reads the lists only from public addresses: a list's host and every redirect it gives
  are resolved by the service and checked by the same rule as the proxies (`internal/netguard`).
- The ruCaptcha client never follows a redirect, which would replay the key to another host.
- `serve --config` applies `ruCaptcha.rateLimit` and `timeOut`.
- A round of the lists reads three at a time and keeps only candidates; every list is bounded
  at 4 MB and 100,000 lines (was 16 MB and 1,000,000), so seven lists at their bound take about
  80 MiB instead of about 800.
- The ruCaptcha client no longer hangs when a request fails while the lock is held.
