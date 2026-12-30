# Contributing

Thank you for your interest. Issues and pull requests are welcome.

## Before you start

- For a larger change (a new source, a new API field, a change of the scoring), open an issue
  first, so that we agree on the approach before you write the code.
- A security problem is not an issue: see [SECURITY.md](SECURITY.md).

## The rules the code keeps

- **No network in tests.** Tests run against an internet inside the test process:
  `internal/proxytest` (HTTPS sites, HTTP CONNECT and SOCKS5 proxies under public-looking
  addresses) and `internal/wire/wiretest`. A test that needs the real internet is opt-in behind
  an environment variable (see `internal/service/live_test.go`) and never runs in CI.
- **Public addresses only.** The service connects to public unicast IPv4 addresses only, and
  probe URLs and gateway targets must be public names. Every new source, connection or redirect
  goes through `internal/netguard` and keeps that rule; a change that weakens it will not be
  merged.
- **No captcha solving on callers' sites.** The solver is used only by the captcha collectors of
  the proxy-list sites. A challenge on a site a caller registers stays a refusal.
- **No secrets.** Never commit a key, a token, a `config.yaml` or a `.env`. Keys never go into a
  URL, a log line or an error text.
- **Errors name what is wrong.** A wrong setting stops the start with the variable's name.

## Checks

Run before you push; CI runs the same:

```bash
gofmt -l .                  # must print nothing
go vet ./...
go test -race ./...         # a few minutes: the service and pool packages are the slow ones
tools/oss-scan.sh           # no private names or key-shaped strings
docker build --target static .
docker build --target full .
```

`make test` runs the first three.

## Pull requests

- One topic per pull request, with tests for what changed.
- Commit messages: `<area>: <what>`, for example `pool: retire a proxy after two failures`.
- Update [docs/API.md](docs/API.md) when the API changes, [README.md](README.md) for a new
  setting, [docs/SOURCES.md](docs/SOURCES.md) for a new list (with its terms and a measurement),
  and [CHANGELOG.md](CHANGELOG.md).
- By contributing you agree that your contribution is licensed under the [MIT licence](LICENSE).
