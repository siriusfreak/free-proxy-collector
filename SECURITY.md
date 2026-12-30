# Security policy

## Reporting a vulnerability

Please do not open a public issue. Report it privately through GitHub: the **Security** tab of
this repository, **Report a vulnerability** (private vulnerability reporting). Include what you
found, how to reproduce it, and the version or commit.

You should get an answer within a week. Once a fix is ready it is released and the advisory is
published, with credit to you unless you prefer otherwise.

## Supported versions

Only the latest release, and the `main` branch, get security fixes.

## What counts

Anything that breaks the service's promises, for example:

- the service connecting to a private, loopback, link-local or otherwise non-public address
  (through a list, a probe URL, the gateway, a redirect, DNS, or the captcha collectors' browser);
- the API accepting a call without the token when `FPC_API_TOKEN` is set;
- a key or token appearing in a log line, an error, a URL, the state file or `/metrics`;
- a list, a proxy or a site making the service use unbounded memory, files or connections.

Out of scope: the free proxies themselves (they are untrusted by design), and the gateway being
an open proxy when its port is published (it has no authentication by design: see "Running it
safely" in the README).
