# Local Configuration Vulnerability Scanner

A dependency-free Node.js mini project for checking a local web application
project for common insecure configurations.

## Run

Requires Node.js 18 or newer.

```text
node scanner.js <path-to-project>
```

Exit codes:

- `0`: scan completed without high-severity findings (medium and informational
  findings may still be listed).
- `1`: scan completed and found one or more high-severity issues.
- `2`: invalid usage or the scan could not be completed.

Run the focused tests with:

```text
npm test
```

## Checks

- Debug mode enabled.
- Wildcard CORS origins.
- Disabled TLS certificate verification.
- Credential-like hardcoded values. Secret values are never printed.
- Floating or remote npm dependency specifiers such as `latest`, `*`, Git URLs,
  or direct HTTP URLs.

The scanner reads local source and configuration files only. It does not open
ports, send requests, or connect to a target. It is a lightweight audit aid,
not a substitute for dependency advisory tools or a full security assessment.
The dependency check identifies floating/remote declarations; it does not
compare versions against a live vulnerability database.
