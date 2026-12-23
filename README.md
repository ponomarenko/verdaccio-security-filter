# Verdaccio Security Filter

Stops vulnerable, malicious and freshly published npm packages at your [Verdaccio](https://verdaccio.org/) registry, before `npm install` or `npm ci` can download them.

[![Stand With Ukraine](https://raw.githubusercontent.com/vshymanskyy/StandWithUkraine/main/badges/StandWithUkraine.svg)](https://stand-with-ukraine.pp.ua)
[![npm version](https://img.shields.io/npm/v/verdaccio-security-filter.svg)](https://www.npmjs.com/package/verdaccio-security-filter)
[![npm downloads](https://img.shields.io/npm/dm/verdaccio-security-filter.svg)](https://www.npmjs.com/package/verdaccio-security-filter)
[![CI](https://github.com/ponomarenko/verdaccio-security-filter/actions/workflows/ci.yml/badge.svg)](https://github.com/ponomarenko/verdaccio-security-filter/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/ponomarenko/verdaccio-security-filter/badge)](https://scorecard.dev/viewer/?uri=github.com/ponomarenko/verdaccio-security-filter)
[![Node](https://img.shields.io/badge/node-%3E%3D22-brightgreen)](./package.json)
[![Verdaccio](https://img.shields.io/badge/Verdaccio-6.x%20%7C%207.x-orange)](https://verdaccio.org/)

## Quick start

Want to see it block something first? Run the [Docker demo](./examples/docker): one command, nothing to configure.

```bash
npm install -g verdaccio-security-filter
```

Add this to Verdaccio's `config.yaml` and restart it. If the file already has a `filters` or `middlewares` block (the default config does), put the `security-filter` entry inside it: YAML does not allow the same key twice.

```yaml
filters:
  security-filter: &security-filter
    dryRun: true              # only logs; remove this line to start blocking
    cveCheck:
      enabled: true
      autoBlock: true
      severity: [high, critical]
    packageAge:
      enabled: true
      minVersionAgeDays: 3

middlewares:
  security-filter: *security-filter
```

The log now shows what would be blocked:

```
[Security Filter] [DRY RUN] [filter_metadata] lodash: would remove 115 of 117 version(s)
```

Without `dryRun`, npm resolves ranges to the versions that are left, and a lockfile pinned to a removed version fails with the reason:

```
npm error 403 403 Forbidden - GET http://localhost:4873/lodash/-/lodash-4.17.19.tgz - Package blocked by security filter: Version 4.17.19 was removed by the security filter: Package has 115 vulnerable version(s)
```

More setups: [full protection](#full-protection-dual-layer), [whitelist only](#enterprise-whitelist-mode), [all options](#-configuration-reference).

## Do you need it?

Verdaccio ships with its own filter, [`@verdaccio/package-filter`](https://www.npmjs.com/package/@verdaccio/package-filter). If blocking by name, version and age is enough, use that one: there is nothing to install. Both can run side by side under `filters`.

| | Built-in `package-filter` | `security-filter` |
|---|---|---|
| Block by name, scope, version range | ✅ globs | ✅ regular expressions, exact scopes |
| Hide versions younger than N days | ✅ | ✅ |
| Known vulnerabilities and malware (OSV) | ❌ | ✅ by severity |
| License policy | ❌ | ✅ SPDX expressions |
| npm registry signatures | ❌ | ✅ |
| Provenance downgrade (stolen npm token) | ❌ | ✅ presence, not Sigstore verification |
| Typosquatting | ❌ | ✅ |
| Approved packages only (whitelist mode) | ❌ | ✅ |
| Dry run | ❌ | ✅ |
| Metrics and webhook / Slack alerts | ❌ | ✅ |
| Tarball of a blocked version, as `npm ci` requests it | 404; on Verdaccio 7 a tarball already in the cache is still served | 403 with the reason, cached or not |
| Exceptions that override every rule (`allow`) | ✅ | ❌ |
| Replace a blocked version with an older one | ✅ | ❌ |
| Freeze the registry at a date, hide deprecated versions | ✅ | ❌ |
| Installation | included | separate package, Node.js 22+ |

<sub>Compared in December 2026: `package-filter` 13.3 on Verdaccio 6 and 14.0.0-next on Verdaccio 7.</sub>

## 🚀 Features

### ✅ Implemented Features

#### 🔒 Version Management
- **Version Range Blocking** - Block vulnerable versions using semver ranges
  - Matching versions are hidden from metadata and their tarballs return 403, so npm resolves to the highest allowed version
- **Exact Version Blocking** - Block specific package@version combinations
- **Semver Support** - Full semver syntax (`^`, `~`, `>`, `>=`, `<`, `<=`, `x`, `*`)

#### 🛡️ CVE & Vulnerability Scanning
- **OSV Database Integration** - Automatic vulnerability scanning via [OSV API](https://osv.dev/)
- **Severity Filtering** - Filter by severity: `low`, `medium`, `high`, `critical`
- **Auto-Block Vulnerable Versions** - Remove versions with known CVEs from metadata
- **Caching System** - One OSV lookup per package, cached per package with a configurable refresh interval

#### ⚖️ License Compliance
- **License Filtering** - Enforce license policies with allowed/blocked lists
- **SPDX Expression Support** - Parse complex license expressions (OR/AND operators)
- **Require License** - Option to block packages without license information
- **Pre-defined Lists** - Common open-source and copyleft license collections

#### 🔐 Access Control
- **Whitelist Mode** - Only explicitly approved packages allowed
- **Pattern-based Whitelisting** - Regex patterns for package approval
- **Version Constraints** - Lock approved packages to specific version ranges
- **Scope Control** - Whitelist/blacklist package scopes (@scope/package)

#### 📊 Monitoring & Observability
- **Enhanced Logging** - Configurable log levels (`debug`, `info`, `warn`, `error`)
- **Metrics Collection** - Track security events (blocks with their reason, author blocks)
- **Webhook Notifications** - POST block and optionally warn-only events to any HTTP endpoint or a Slack-compatible incoming webhook, signed with HMAC-SHA256 on request
- **Security Audit Trail** - Detailed logging of all security decisions
- **Customizable Output** - Log to stdout or file in JSON format

#### 🔍 Additional Security
- **Pattern-based Blocking** - Block suspicious packages by name patterns (regex)
- **Package Age Filtering** - Block packages or versions that are too new (protect against newly published malicious packages)
  - **Minimum Package Age** - Require packages to exist for a minimum number of days
  - **Minimum Version Age** - Require specific versions to exist for a minimum number of days
  - **Warn-Only Mode** - Log warnings without blocking
- **Registry Signature Verification** - Remove versions whose npm registry signature does not verify
- **Provenance Downgrade Detection** - Remove versions published without npm provenance after the package started publishing with it
- **Typosquatting Detection** - Block names one typo away from a popular npm package or your own protected names (`lodahs`, `expres`)
- **Author Filtering** - Block packages based on author information
  - **Block by Author Name** - Block specific author names or patterns
  - **Block by Email** - Block specific email addresses or patterns
  - **Block by Email Domain** - Block entire email domains (e.g., `.ru`, `yandex.ru`)
  - **Block by Region** - Block authors from specific regions based on email domains
  - **Maintainer & Contributor Checking** - Validates all package maintainers and contributors
  - **Warn-Only Mode** - Log warnings without blocking
- **Middleware Interception** - HTTP middleware that blocks tarball downloads for blocked packages
  - Prevents blocked packages from being installed as dependencies
  - Intercepts requests to `/:package/-/:filename.tgz` routes
  - Returns 403 Forbidden with detailed error messages
- **Metadata Validation** - Verify package integrity and detect dangerous characters

#### ⚙️ Reliability & Error Handling
- **Fail-Safe/Fail-Closed Configuration** - Choose error handling strategy
  - **Fail-Open (Default)** - Allow packages on errors (availability priority)
  - **Fail-Closed** - Block packages on errors (security priority)
  - **Granular Control** - Different strategies for filter, CVE, and license checks
- **Retry Logic** - Automatic retry with exponential backoff for API calls
  - 3 retries with increasing delays (1s, 2s, 4s)
  - Rate limiting detection and handling
  - Request timeout protection (10s)
- **Resilient CVE Scanning** - Production-ready vulnerability checking
  - Network failure recovery
  - API timeout protection
  - Graceful degradation on errors

### 🔮 Roadmap

#### Planned
Nothing right now; open an issue with a request.

#### Under consideration
These wait for a concrete request:
- **Snyk integration** - OSV already includes GitHub Security Advisories, so a second source only helps if it knows more
- **Auto-approve criteria** - approve by npm statistics; needs external requests on the request path
- **Sigstore verification of provenance** - verify the attestation bundle itself; needs a new dependency and requests to the registry
- **CLI tool** and **GitHub Action** for checking a rule set outside Verdaccio

#### Done
- [x] **Dry-run mode** - `dryRun: true`
- [x] **Registry signature verification** - `signatures`: npm registry signatures (ECDSA)
- [x] **Provenance attestations** - `provenance`: presence and downgrade detection
- [x] **Typosquatting detection** - `typosquatting`: names within a small edit distance of popular packages
- [x] **Webhook notifications** - `webhook`: block and warn events as JSON or as a Slack message, optional HMAC signature

#### Not planned
- **Rate limiting** and **multi-registry fallback** - Verdaccio already provides both (`rateLimit`, uplinks)
- **Dependency depth limits** and **circular dependency detection** - they need the whole dependency tree resolved inside the proxy on every request
- **Web dashboard**, **ML-based anomaly detection**, **VS Code extension**, **PDF audit reports**, **custom validation scripts** - outside the scope of a filter plugin; the JSON metrics output is the integration point

## 📦 Installation

### Prerequisites

- Node.js >= 22.0.0
- Verdaccio >= 5.0.0; 7.x or 6.11.4+ recommended. Verdaccio 6 releases before 6.11.4 depend on a `minimatch` version with known denial-of-service issues ([GHSA-g3hv-75wg-m249](https://github.com/advisories/GHSA-g3hv-75wg-m249)); 6.11.4 ships `minimatch` 11.0.9, outside the affected ranges.

```bash
npm install -g verdaccio
```

### Install Plugin

```bash
# Install from npm
npm install -g verdaccio-security-filter

# Or install locally for development
git clone https://github.com/ponomarenko/verdaccio-security-filter.git
cd verdaccio-security-filter
npm install
npm run build
npm link
```

## 🔧 How It Works

The plugin works in two layers. Configure both: the same settings go under `filters` and under `middlewares`. See [DUAL-LAYER-ARCHITECTURE.md](./DUAL-LAYER-ARCHITECTURE.md) for the design.

### Layer 1: Metadata Filtering (`filter_metadata`)
Runs inside Verdaccio when package metadata is read, so it sees every version:
1. Removes versions blocked by `blockedVersions`, `versionRangeRules` and `whitelist.versions`
2. Removes versions rejected by the CVE, license, age and author checks
3. Blocks the package as a whole when no version is left, or when the package itself is not allowed

npm then resolves ranges against the versions that are left.

### Layer 2: Middleware (`register_middlewares`)
Runs first on every `GET` request:
1. Blocks packages by name: whitelist, patterns, scopes
2. Blocks tarball downloads of blocked versions, even if a client has stale metadata or a lockfile. This covers the versions layer 1 removed (CVE, license, signatures, provenance, age, author): `npm ci` downloads the tarballs pinned in `package-lock.json` without asking for the metadata, so for a tarball without a decision younger than 5 minutes, or one for a version published after the decision, the middleware loads the package metadata through Verdaccio's storage, which runs layer 1. Parallel requests for a package share one load, and only clients that may read the package trigger it. The cost is one metadata load per package per 5 minutes during `npm ci`, which reaches the uplink when Verdaccio's cached copy is older than the uplink's `maxage`. If the metadata cannot be loaded, the tarball is served, or refused with `errorHandling.onFilterError: fail-closed`; the load is retried after 30 seconds. The 403 names the check that removed the version, e.g. `Version 1.0.0 was removed by the security filter: License 'GPL-3.0' is not in allowed list`. Needs both layers configured.
3. Turns a whole-package block from layer 1 into an HTTP error that carries the reason

### What a client sees

A removed version is simply missing from the metadata. A blocked package or tarball is answered with **403 Forbidden**, and the reason is in the `error` field, which npm prints:

```
npm install hawk
npm error code E403
npm error 403 403 Forbidden - GET http://localhost:4873/hawk - Package blocked by security filter: Package is not in whitelist
```

```json
{
  "error": "Package blocked by security filter: License 'GPL-3.0' is not in allowed list",
  "package": "some-package",
  "reason": "License 'GPL-3.0' is not in allowed list",
  "security": { "blocked": true, "reason": "...", "plugin": { "name": "verdaccio-security-filter", "version": "..." } },
  "timestamp": "2026-01-15T10:30:00.000Z"
}
```

The 403 for packages blocked in layer 1 (CVE, license, age, author, fail-closed errors) needs the middleware. With only `filters` configured, such a package is returned with an empty version list and npm reports "No versions available" without a reason.

## ⚙️ Configuration

### Middleware Only

Minimal configuration using only Layer 2 (Middleware). It filters by name, scope and version; the CVE, license and age checks need the `filters` block:

```yaml
middlewares:
  security-filter:
    enabled: true
    mode: whitelist
    whitelist:
      packages:
        - lodash
        - express
      patterns:
        - "^@types/.*"
```

### Full Protection (Dual-Layer)

**Recommended:** Use both layers for maximum security. The YAML anchor (`&security-filter`) gives both blocks the same settings without repeating them:

```yaml
# Layer 1: Metadata filtering
filters:
  security-filter: &security-filter
    enabled: true

    mode: whitelist
    whitelist:
      packages: [lodash, express]
      patterns: ["^@types/.*"]

    blockedVersions:
      - "lodash@4.17.20"

    cveCheck:
      enabled: true
      autoBlock: true
      severity: [critical, high]

    licenses:
      allowed: [MIT, Apache-2.0, BSD-3-Clause]

    packageAge:
      enabled: true
      minPackageAgeDays: 7

# Layer 2: Middleware interception, same settings
middlewares:
  security-filter: *security-filter
```

> **CVE, license, age, author, signature and provenance checks run only under `filters`.** Set under `middlewares` alone they do nothing, and the plugin logs a `NOT ACTIVE` warning at start-up. The `packages` section needs no special setting.

### Advanced Configuration with CVE Scanning

```yaml
# Layer 1: Metadata filtering
filters:
  security-filter:
    enabled: true

    # CVE vulnerability scanning
    cveCheck:
      enabled: true
      databases:
        - osv
      severity:
        - high
        - critical
      autoBlock: true
      updateInterval: 24          # hours
      cacheDir: ./.security-cache

    # License compliance
    licenses:
      allowed:
        - MIT
        - Apache-2.0
        - BSD-3-Clause
      blocked:
        - GPL-3.0
        - AGPL-3.0
      requireLicense: true

    # Package age filtering
    packageAge:
      enabled: true
      minPackageAgeDays: 7       # Packages must be at least 7 days old
      minVersionAgeDays: 3       # Versions must be at least 3 days old
      warnOnly: false            # Block instead of just warning

    # Version range rules
    versionRangeRules:
      - package: lodash
        range: "<4.17.21"
        strategy: block
        reason: "CVE-2021-23337: Command injection"

      - package: minimist
        range: "<1.2.6"
        strategy: block
        reason: "CVE-2021-44906: Prototype pollution"

# Layer 2: Middleware interception
middlewares:
  security-filter:
    enabled: true
```

### Enterprise Whitelist Mode

```yaml
# Layer 1: Metadata filtering
filters:
  security-filter:
    enabled: true

    # Only approved packages allowed
    mode: whitelist

    whitelist:
      packages:
        - lodash
        - express
        - react
      patterns:
        - "^@mycompany/.*"
        - "^@types/.*"
      versions:
        lodash: "^4.17.21"
        express: "^4.18.0"

    # Enhanced logging
    logger:
      level: info
      enabled: true
      includeTimestamp: true

    # Metrics for analytics
    metrics:
      enabled: true
      output: file
      filePath: ./security-metrics.json

# Layer 2: Middleware interception
middlewares:
  security-filter:
    enabled: true
```

### High Security Configuration

```yaml
# Layer 1: Metadata filtering
filters:
  security-filter:
    enabled: true
    mode: whitelist

    whitelist:
      packages:
        - lodash
        - axios
      versions:
        lodash: "4.17.21"    # Lock to exact version
        axios: "1.6.0"

    cveCheck:
      enabled: true
      databases: [osv]
      severity: [low, medium, high, critical]  # Block ALL
      autoBlock: true
      updateInterval: 6                         # Check every 6 hours

    licenses:
      allowed: [MIT, Apache-2.0, BSD-3-Clause]
      blocked: [GPL-3.0, AGPL-3.0, LGPL-3.0]
      requireLicense: true

    logger:
      level: debug             # Log everything
      enabled: true
      includeTimestamp: true

    metrics:
      enabled: true
      output: file
      filePath: /var/log/verdaccio/security-metrics.jsonl

# Layer 2: Middleware interception
middlewares:
  security-filter:
    enabled: true
```

## 📚 Configuration Reference

### Main Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `mode` | `string` | `blacklist` | Filter mode: `blacklist` or `whitelist` |
| `dryRun` | `boolean` | `false` | Log and record every decision, but block nothing. See [Dry-run mode](#dry-run-mode) |
| `blockedVersions` | `string[]` | `[]` | List of `package@version` to block |
| `blockedPatterns` | `string[]` | `[]` | Regex patterns for package names |
| `allowedScopes` | `string[]` | `[]` | Allowed package scopes |
| `blockedScopes` | `string[]` | `[]` | Blocked package scopes |

### Dry-run mode

Set `dryRun: true` to see what a rule set would do before enforcing it. Put it in both the `filters` and the `middlewares` block, like the rest of the configuration.

```yaml
dryRun: true
```

While it is on:

- every check runs as usual, including CVE lookups
- nothing is blocked: metadata is served unchanged and every tarball can be downloaded
- each decision is logged at `warn` with a `[DRY RUN]` marker, followed by a summary such as `lodash: would remove 115 of 117 version(s)`
- metrics events and [webhook notifications](#webhook-options) carry `"dryRun": true`
- one warning at start-up says that dry-run is active

Recommended before turning on `cveCheck.autoBlock`, a license policy or the author filter on a registry that is already in use.

### CVE Check Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `cveCheck.enabled` | `boolean` | `false` | Enable CVE scanning |
| `cveCheck.databases` | `string[]` | `['osv']` | Vulnerability databases. Only `osv` is implemented; it already includes GitHub Security Advisories |
| `cveCheck.severity` | `string[]` | `['high', 'critical']` | Severity levels to act on. See [how severity is determined](#how-severity-is-determined) |
| `cveCheck.autoBlock` | `boolean` | `false` | Remove vulnerable versions from metadata (whole package blocked if every version is vulnerable) |
| `cveCheck.updateInterval` | `number` | `24` | How long a package's vulnerability data is cached (hours) |
| `cveCheck.cacheDir` | `string` | `./.security-cache` | Cache directory path |
| `cveCheck.url` | `string` | `https://api.osv.dev` | Base URL of an OSV-compatible API, see [Proxies and closed networks](#proxies-and-closed-networks) |

> **Note on removed versions and dist-tags:** whenever a check removes versions (CVE `autoBlock`, license, author, age, version rules, `whitelist.versions`), the other versions stay installable. The plugin drops every dist-tag that points to a removed version. Verdaccio then points `latest` at the highest version that is left (verified with Verdaccio 6.2), so `npm install <pkg>` keeps working. Other dist-tags that pointed to a removed version are gone.

> **When OSV is unreachable:** a lookup gets one retry with a 5 second timeout each. After a failure the same package is not looked up again for 60 seconds. Previously cached data, even if older than `updateInterval`, keeps being used. With no cached data, `errorHandling.onCveCheckError` decides: `fail-open` serves the package unchecked, `fail-closed` blocks it.

### Proxies and closed networks

The CVE check sends package names to `https://api.osv.dev`. No other check makes requests of its own.

**Behind an HTTP proxy**, set these environment variables for the Verdaccio process:

```bash
export HTTPS_PROXY=http://proxy.example.com:3128
export NO_PROXY=localhost,127.0.0.1,.internal.example.com
export NODE_USE_ENV_PROXY=1
```

`NODE_USE_ENV_PROXY` needs Node.js 22.21 or 24. Do not leave it out: Verdaccio reads `HTTPS_PROXY` for its uplinks by itself, so packages keep arriving, but the plugin's requests (OSV and webhooks) ignore the proxy without it. The same goes for `https_proxy` in `config.yaml`, which covers only the uplinks. If the proxy re-signs TLS traffic, point `NODE_EXTRA_CA_CERTS` at its CA certificate.

**With an internal mirror**, set `cveCheck.url`. The plugin sends `POST <url>/v1/query`, so a reverse proxy that forwards to `https://api.osv.dev` is enough:

```yaml
cveCheck:
  enabled: true
  autoBlock: true
  url: https://osv.internal.example.com
```

An invalid URL is reported at start-up. The plugin never falls back to the public API, so package names do not leave your network by accident.

**Check that it works.** With the default `onCveCheckError: fail-open`, packages are served unchecked while OSV is unreachable, and the log says `CVE check failed`. In a closed network, use `fail-closed` once lookups work. Without any route to OSV, leave `cveCheck` off and block known versions with `versionRangeRules`; the license, age, signature, provenance and typosquatting checks work without OSV.

### How severity is determined

For each OSV record, in this order:

1. Malicious-package reports (ids starting with `MAL-`) are `critical`. They carry no severity information in OSV.
2. The rating of the source database (GitHub Security Advisories: `LOW`, `MODERATE`, `HIGH`, `CRITICAL`).
3. The CVSS v3.0 / v3.1 base score computed from the vector.
4. A record with only a CVSS v4 vector is treated as `high`: v4 vectors are not scored.
5. A record with no severity information at all is `medium`.

Cached results keep the severity they were stored with until they are refreshed (`cveCheck.updateInterval`).

### License Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `licenses.allowed` | `string[]` | `[]` | Allowed license list |
| `licenses.blocked` | `string[]` | `[]` | Blocked license list |
| `licenses.requireLicense` | `boolean` | `true` with `allowed`, otherwise `false` | Reject versions without a license field |

The license check runs when `licenses.allowed` or `licenses.blocked` is not empty, or `licenses.requireLicense` is `true`. Every version is checked: versions with a rejected license are removed from the metadata, and the package is blocked as a whole only when no version is left.

### Whitelist Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `whitelist.packages` | `string[]` | `[]` | Approved package names |
| `whitelist.patterns` | `string[]` | `[]` | Regex patterns for approval |
| `whitelist.versions` | `object` | `{}` | Version constraints per package |

### Logger Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `logger.level` | `string` | `info` | Log level: `debug`, `info`, `warn`, `error` |
| `logger.enabled` | `boolean` | `true` | Enable logging |
| `logger.includeTimestamp` | `boolean` | `false` | Include timestamps in logs |

### Metrics Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `metrics.enabled` | `boolean` | `false` | Enable metrics collection |
| `metrics.output` | `string` | `stdout` | Output: `stdout` or `file` |
| `metrics.filePath` | `string` | `./security-metrics.json` | Metrics file path |

### Webhook Options

Sends every block event, and on request every warn-only decision, to an HTTP endpoint. It does not depend on `metrics.enabled`.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `webhook.enabled` | `boolean` | `false` | Enable webhook notifications |
| `webhook.url` | `string` | - | Endpoint that receives a `POST` with a JSON body |
| `webhook.format` | `string` | `json` | `json`: the events as they are. `slack`: a `{ "text": ... }` message for Slack incoming webhooks and services that accept the same body (Mattermost, Rocket.Chat, Discord's `/slack` endpoint) |
| `webhook.headers` | `object` | `{}` | Extra request headers, for example `Authorization` |
| `webhook.timeoutMs` | `number` | `5000` | Timeout of one delivery attempt |
| `webhook.repeatIntervalMinutes` | `number` | `60` | The same event is sent at most once per interval; `0` sends every occurrence |
| `webhook.secret` | `string` | - | Signs every request with HMAC-SHA256, see [Signature](#webhook-signature) |
| `webhook.events` | `('block' \| 'warn')[]` | `['block']` | `warn` adds the decisions that are only logged: warn-only modes, unsigned versions, provenance warnings, CVEs with `autoBlock` off |

```yaml
webhook:
  enabled: true
  url: ${SECURITY_WEBHOOK_URL}
  format: slack
```

```yaml
webhook:
  enabled: true
  url: https://alerts.example.com/hooks/verdaccio
  headers:
    Authorization: Bearer ${SECURITY_WEBHOOK_TOKEN}
```

**Secrets.** `${NAME}` in `url` and in header values is replaced with the environment variable `NAME`, so a token does not have to be written into `config.yaml`. If a referenced variable is not set, the webhook stays off and the log says which one. Log messages name only the host of the endpoint, never the full URL.

**Delivery.** Events are collected for 5 seconds and sent as one request, so a burst of blocks becomes one message. Sending happens in the background and never delays a response to npm. A failed request is retried twice (after 1 and 4 seconds) on network errors, `429` and `5xx`; after that the batch is dropped with a warning in the log. At most 1000 events wait for an endpoint that does not answer.

**Repeats.** A blocked package is requested again on every `npm install`. An event with the same package, version(s) and reason is therefore sent once per `repeatIntervalMinutes`; the metrics output still records every attempt.

**Warnings.** With `events: [block, warn]`, every decision that is only logged is sent as an event with `"event": "warn"`: `warnOnly` of age, author, typosquatting and signatures, `onMissing: warn` of signatures and provenance, `onDowngrade: warn`, and CVEs found while `autoBlock` is off. Each kind of warning about a package is logged and sent at most once per 10 minutes, shared by both layers, and then once per `repeatIntervalMinutes` by the webhook. Warnings go to the webhook only; the metrics output and its counters keep block events alone. `events: [warn]` sends warnings without blocks, for example to a separate channel.

<a id="webhook-signature"></a>**Signature.** With `secret` set (`${NAME}` works here too), every request carries two headers:

- `X-Webhook-Timestamp`: Unix time in seconds when the request was sent
- `X-Webhook-Signature`: `sha256=` and the hex HMAC-SHA256 of `<timestamp>.<raw body>` with the secret

Every attempt, retries included, is signed afresh. The receiver recomputes the HMAC over the raw body, compares in constant time and rejects old timestamps, so a captured request cannot be replayed later:

```js
const crypto = require('crypto');

function verify(rawBody, headers, secret, toleranceSeconds = 300) {
    const timestamp = headers['x-webhook-timestamp'];
    const received = Buffer.from(String(headers['x-webhook-signature'] || ''));
    const expected = Buffer.from('sha256=' + crypto.createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest('hex'));
    const fresh = Math.abs(Date.now() / 1000 - Number(timestamp)) <= toleranceSeconds;
    return fresh && received.length === expected.length && crypto.timingSafeEqual(received, expected);
}
```

Slack incoming webhooks ignore the headers; signing matters for your own receivers.

**With both layers configured**, put `webhook` in the `filters` and the `middlewares` block, like the rest of the configuration: name, scope and tarball blocks are reported by the middleware, removed versions by the filter.

The `json` body. Each entry of `events` has the fields described in [Metrics & Monitoring](#-metrics--monitoring):

```json
{
  "source": "verdaccio-security-filter",
  "version": "1.5.0",
  "sentAt": "2026-01-15T10:30:05.000Z",
  "events": [
    {
      "timestamp": "2026-01-15T10:30:00.000Z",
      "event": "block",
      "packageName": "evil-pkg",
      "version": "*",
      "reason": "Package name matches blocked pattern"
    },
    {
      "timestamp": "2026-01-15T10:30:02.000Z",
      "event": "warn",
      "packageName": "left-pad",
      "reason": "Missing provenance",
      "metadata": { "versions": ["1.0.0", "1.1.0"] }
    }
  ]
}
```

`dropped` is added when earlier events were discarded because the queue was full.

The `slack` body:

```json
{
  "text": "*Verdaccio security filter*: 3 event(s)\n• blocked `evil-pkg`: Package name matches blocked pattern\n• blocked `lodash` (2 version(s): 4.17.19, 4.17.20): Package has 2 vulnerable version(s)\n• warning `left-pad` (2 version(s): 1.0.0, 1.1.0): Missing provenance"
}
```

### Package Age Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `packageAge.enabled` | `boolean` | `false` | Enable package age filtering |
| `packageAge.minPackageAgeDays` | `number` | `0` | Minimum age for packages (days) |
| `packageAge.minVersionAgeDays` | `number` | `undefined` | Minimum age for versions (days) |
| `packageAge.warnOnly` | `boolean` | `false` | Only warn, don't block |

### Author Filter Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `authorFilter.enabled` | `boolean` | `false` | Enable author filtering |
| `authorFilter.blockedAuthors` | `string[]` | `[]` | List of author names to block |
| `authorFilter.blockedAuthorPatterns` | `string[]` | `[]` | Regex patterns for author names |
| `authorFilter.blockedEmails` | `string[]` | `[]` | List of email addresses to block |
| `authorFilter.blockedEmailPatterns` | `string[]` | `[]` | Regex patterns for author emails |
| `authorFilter.blockedEmailDomains` | `string[]` | `[]` | Email domains to block (e.g., `.ru`, `yandex.ru`) |
| `authorFilter.blockedRegions` | `string[]` | `[]` | Region codes to block (`ru`, `cn`, `by`, `kp`, `ir`, `sy`, `cu`, `sd`) |
| `authorFilter.requireVerifiedEmail` | `boolean` | `false` | Require author email information |
| `authorFilter.warnOnly` | `boolean` | `false` | Only warn, don't block |

Every version is checked against the author rules: versions published by a blocked author are removed from the metadata, and the package is blocked as a whole only when no version is left.

### Typosquatting Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `typosquatting.enabled` | `boolean` | `false` | Enable typosquatting detection |
| `typosquatting.maxDistance` | `number` | `1` | Edits allowed between a name and a target; swapping two adjacent letters counts as one |
| `typosquatting.minLength` | `number` | `5` | Names shorter than this are not checked |
| `typosquatting.protectedNames` | `string[]` | `[]` | Extra names to protect, e.g. your internal packages |
| `typosquatting.ignore` | `string[]` | `[]` | Names never flagged, for false positives |
| `typosquatting.warnOnly` | `boolean` | `false` | Only warn, don't block |

The targets are the top 1000 npm packages by downloads plus `protectedNames`. A name that is itself one of the ~17,000 established npm packages (such as `preact` next to `react`) is never flagged. The list ships with the plugin, so no request leaves the registry, and results are cached per name (last 5000); maintainers refresh it with `npm run update:popular`. In `mode: whitelist` the check is skipped: the whitelist already decides which names are allowed.

```yaml
typosquatting:
  enabled: true
  protectedNames: ['@acme/core', 'acme-ui']
  ignore: ['lodash-ext']
```

### Signature Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `signatures.enabled` | `boolean` | `false` | Verify npm registry signatures |
| `signatures.onMissing` | `'allow' \| 'warn' \| 'block'` | `'warn'` | What to do with versions that have no verifiable signature |
| `signatures.warnOnly` | `boolean` | `false` | Log invalid signatures instead of removing the version |
| `signatures.keys` | `{ keyid, key, expires }[]` | npm's keys | Replaces the bundled keys, in the shape of `registry.npmjs.org/-/npm/v1/keys` |

npm signs every version: the signature covers `<name>@<version>:<integrity>`. A version whose signature does not verify is removed from the metadata, and the package is blocked when no version is left. This catches accidental or naive corruption of `integrity` in Verdaccio's cache or on the way from the registry. Someone who can rewrite metadata deliberately can also delete the signature or point it at an unknown key, which turns the version into an *unsigned* one: only `onMissing: block` stops that. A signed manifest copied under another version number fails, because the version number is part of the signed text. The check does not catch a compromised author account, because npm signs those versions honestly.

A version is *unsigned* when it has no signature, no `integrity`, or only signatures by unknown keys. Packages published straight to Verdaccio are unsigned. With the default `onMissing: warn` they are served, and one warning per package is logged at most every 10 minutes. An unknown key never blocks, so a key rotation at npm does not break installs; add the new key to `keys` to verify it. An expired key is accepted only for versions published before it expired. A tarball of a removed version is refused like every other removed version, see [Layer 2](#layer-2-middleware-register_middlewares).

```yaml
signatures:
  enabled: true
  onMissing: warn
```

### Provenance Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `provenance.enabled` | `boolean` | `false` | Check npm provenance attestations |
| `provenance.onDowngrade` | `'allow' \| 'warn' \| 'block'` | `'block'` | Versions without provenance published after the first version with it |
| `provenance.onMissing` | `'allow' \| 'warn' \| 'block'` | `'allow'` | Packages that never published with provenance |

A version published from CI with `npm publish --provenance` carries a [provenance attestation](https://docs.npmjs.com/generating-provenance-statements) (`dist.attestations`, SLSA predicate type). Registry signatures do not help when an author's account or token is stolen: npm signs such a version honestly. A stolen token is usually used outside the project's CI, so the new version arrives without provenance while earlier versions had it. That is a *downgrade*: a version without provenance published after the earliest version with it. With the default `onDowngrade: block` it is removed from the metadata, so npm resolves the previous version; the package is blocked only when no version is left.

Versions published before the package adopted provenance are kept. A version without a publish time counts as published last, and when any attested version has no publish time, every version without provenance counts as a downgrade. Most packages have never published with provenance, hence `onMissing: allow`; `warn` logs one warning per package at most every 10 minutes. A maintainer who once publishes by hand triggers a downgrade: in blacklist mode, add the package to `whitelist.packages` or `whitelist.patterns` to skip the check. In whitelist mode every served package is on the list, so all of them are checked; use `onDowngrade: warn` there if a skip is needed. The attestation is detected, not cryptographically verified. A tarball of a removed version is refused, see [Layer 2](#layer-2-middleware-register_middlewares).

```yaml
provenance:
  enabled: true
  onDowngrade: block
  onMissing: allow
```

### Error Handling Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `errorHandling.onFilterError` | `'fail-open' \| 'fail-closed'` | `'fail-open'` | Strategy when filter errors occur |
| `errorHandling.onCveCheckError` | `'fail-open' \| 'fail-closed'` | `'fail-open'` | Strategy when the vulnerability lookup fails and no cached data exists |

**Error Handling Strategies:**
- **fail-open** (Default): Allow packages through on errors (prioritizes availability)
- **fail-closed**: Block packages on errors (prioritizes security)

**Example Configuration:**
```yaml
# Production: Security-first approach
errorHandling:
  onFilterError: fail-closed
  onCveCheckError: fail-closed

# Development: Availability-first approach
errorHandling:
  onFilterError: fail-open
  onCveCheckError: fail-open

# Balanced: block only when vulnerability data is unavailable
errorHandling:
  onFilterError: fail-open
  onCveCheckError: fail-closed
```

### Version Range Rules

```typescript
{
  package: string;           // Package name
  range: string;             // Semver range
  strategy: 'block';         // 'fallback' is deprecated and behaves like 'block'
  reason?: string;           // Explanation for blocking
}
```

## 📖 Examples

See the [examples](./examples) directory for complete configuration examples:
- [docker](./examples/docker) - Runnable demo: Verdaccio with the plugin and a blocked package
- [basic.yaml](./examples/basic.yaml) - Simple setup for small teams
- [enterprise.yaml](./examples/enterprise.yaml) - Comprehensive security setup
- [high-security.yaml](./examples/high-security.yaml) - Maximum security configuration

## 🧪 Testing

```bash
# Run all tests
npm test

# Run tests with coverage
npm run test:coverage

# Run tests in watch mode
npm run test:watch
```

## 🔧 Development

```bash
# Install dependencies
npm install

# Build
npm run build

# Lint
npm run lint

# Watch mode for development
npm run build -- --watch
```

## 📊 Metrics & Monitoring

When metrics are enabled, the plugin writes one JSON object per event, flushed every 10 seconds or every 100 events.

- `block` - a package, a tarball or some versions were blocked; `reason` says why
- `author_blocked` - the same, decided by the author filter

What `version` holds:

| Situation | Fields |
|---|---|
| A tarball download was refused | `version`: the requested version |
| A package was blocked as a whole | `version`: `"*"` |
| Versions were removed from metadata | no `version`; `metadata.versions` lists them |

Refused requests are recorded every time, because each one is an attempt. Removed versions are recorded once per package and reason, and again only after 10 minutes: metadata is filtered on every request, so the same removal would otherwise be repeated for each of them.

In [dry-run mode](#dry-run-mode) every event carries `"dryRun": true`.

```json
{
  "timestamp": "2026-01-15T10:30:00.000Z",
  "event": "block",
  "packageName": "lodash",
  "reason": "Package has 2 vulnerable version(s)",
  "metadata": { "versions": ["4.17.19", "4.17.20"] }
}
```

## 🛠️ Use Cases

### 1. Block Known Vulnerabilities

```yaml
versionRangeRules:
  - package: lodash
    range: ">=4.17.0 <4.17.21"
    strategy: block
    reason: "CVE-2021-23337: Command injection vulnerability"
```

### 2. Steer Installs to a Patched Version

```yaml
versionRangeRules:
  - package: axios
    range: "0.21.1"
    strategy: block
    reason: "SSRF vulnerability fix"
```

The blocked version disappears from the package metadata, so a range such as `axios@^0.21.0` resolves to the newest allowed version. A lockfile pinned to the blocked version fails with 403 until it is updated.

### 3. Enforce Corporate License Policy

```yaml
licenses:
  allowed:
    - MIT
    - Apache-2.0
    - BSD-3-Clause
  blocked:
    - GPL-3.0
    - AGPL-3.0
  requireLicense: true
```

### 4. Whitelist Only Approved Packages

```yaml
mode: whitelist
whitelist:
  packages:
    - lodash
    - express
  patterns:
    - "^@mycompany/.*"
  versions:
    lodash: "^4.17.21"
```

### 5. Automatic CVE Scanning

```yaml
cveCheck:
  enabled: true
  databases: [osv]
  severity: [high, critical]
  autoBlock: true
  updateInterval: 12
```

### 6. Block Recently Published Packages

```yaml
# Protect against newly published malicious packages
packageAge:
  enabled: true
  minPackageAgeDays: 7       # Package must exist for 7 days
  minVersionAgeDays: 3       # Version must exist for 3 days
  warnOnly: false            # Block, don't just warn
```

### 7. Block Packages by Author/Region

```yaml
# Block packages from specific authors, emails, or regions
authorFilter:
  enabled: true
  # Block specific author names
  blockedAuthors:
    - "Suspicious Author"
    - "Known Bad Actor"
  # Block author names matching patterns
  blockedAuthorPatterns:
    - "^Bot.*"
    - ".*Spammer$"
  # Block specific email addresses
  blockedEmails:
    - "malicious@example.com"
  # Block email patterns
  blockedEmailPatterns:
    - ".*@temporary-mail\\.com$"
  # Block entire email domains
  blockedEmailDomains:
    - ".ru"           # All .ru domains
    - "yandex.ru"     # Specific domain
    - "mail.ru"
  # Block by region (includes multiple common domains)
  blockedRegions:
    - "ru"            # Russia (.ru, yandex.ru, mail.ru, etc.)
    - "cn"            # China (.cn, qq.com, 163.com, etc.)
    - "by"            # Belarus
    - "kp"            # North Korea
  # Require author information
  requireVerifiedEmail: true
  # Warn-only mode (don't block, just log)
  warnOnly: false
```

## 🔐 Security Best Practices

1. **Enable CVE Scanning** - Automatically detect and block vulnerable packages
2. **Use Whitelist Mode** - For maximum security in sensitive environments
3. **Enforce License Compliance** - Prevent legal issues with license filtering
4. **Enable Package Age Filtering** - Block newly published packages to prevent supply chain attacks
5. **Enable Author Filtering** - Block packages from untrusted authors or regions
6. **Enable Metrics** - Track security events for audit and compliance
7. **Regular Updates** - Keep the plugin and CVE database cache updated
8. **Test Rules** - Use dry-run mode (`dryRun: true`) before applying strict rules
9. **Monitor Logs** - Review security logs regularly for suspicious activity

## 🐛 Troubleshooting

### Plugin not loading
- Verify Verdaccio version >= 5.0.0
- Check plugin is listed in `config.yaml` under `filters`
- Ensure plugin is installed globally or linked correctly

### CVE, license or age checks not working
- Look for a `NOT ACTIVE` warning in the start-up log: these checks must be set under `filters`, not only under `middlewares`
- Check connectivity to the OSV API (https://api.osv.dev or `cveCheck.url`). Behind a proxy, see [Proxies and closed networks](#proxies-and-closed-networks)
- Verify `cveCheck.enabled` is `true`
- Check cache directory permissions
- Review logs for API errors

### Tests failing
- Ensure Node.js >= 22.0.0
- Run `npm install` to update dependencies
- Clear Jest cache: `npx jest --clearCache`

### Package blocked unexpectedly
- Check logs for the reason: `logger.level: debug`
- Review all active rules (patterns, scopes, CVE, license)
- In whitelist mode, ensure package is explicitly approved

## 📄 License

MIT © [Vitaliy Ponomarenko](https://github.com/ponomarenko)

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing-feature`)
3. Run tests (`npm test`)
4. Commit your changes (`git commit -m 'Add amazing feature'`)
5. Push to the branch (`git push origin feature/amazing-feature`)
6. Open a Pull Request

## 📞 Support

- **Questions**: [GitHub Discussions](https://github.com/ponomarenko/verdaccio-security-filter/discussions)
- **Issues**: [GitHub Issues](https://github.com/ponomarenko/verdaccio-security-filter/issues)
- **Documentation**: [README](./README.md)
- **Examples**: [Configuration Examples](./examples)

## 🙏 Acknowledgments

- [Verdaccio](https://verdaccio.org/) - The awesome private npm registry
- [OSV](https://osv.dev/) - Open Source Vulnerabilities database
- All contributors and users of this plugin

---

**Made with ❤️ for the npm security community**
