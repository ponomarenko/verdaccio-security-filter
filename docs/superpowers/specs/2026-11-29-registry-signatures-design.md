# Registry signature verification — design

## Why
Roadmap item "Package signature verification", phase 1. Verdaccio proxies npmjs directly over HTTPS,
so the check mainly guards against tampering with Verdaccio's cached metadata (e.g. a swapped
`dist.integrity`) and adds defense in depth if a proxy or mirror ever appears in between.

## Goals / non-goals
- Goal: reject versions whose npm registry signature does not verify.
- Goal: no network, no new dependency.
- Non-goal: provenance / Sigstore attestations (phase 2, waits for a request).
- Non-goal: protection against a compromised author account (npm signs those honestly).
- Anti-goal: an outage when npm rotates keys, or internal (unsigned) packages disappearing by default.

## Approaches
- **A. `onMissing: warn` by default (chosen)** — unsigned versions are served and logged; `block` is opt-in.
- B. `onMissing: block` by default with an `ignore` list for internal scopes — closes "strip the signature",
  but hides internal packages until they are listed.

## Design
Config (off by default):
```yaml
signatures:
  enabled: false
  onMissing: warn     # allow | warn | block — versions without a verifiable signature
  warnOnly: false     # invalid signatures are logged instead of removed
  keys: []            # optional override: [{ keyid, key, expires }], same shape as npm's keys endpoint
```

Per version (`name`, `version`, `dist.integrity`, `dist.signatures`, `time[version]`):
1. **Verifiable** = has `integrity` and at least one signature whose `keyid` is a known key that was not
   expired at `time[version]` (`expires: null` never expires; an expired key with no publish time is not usable).
2. Not verifiable (no signatures, no integrity, unknown or unusable key) → **missing** → `onMissing`.
3. Verifiable → check each such signature with `crypto.verify('sha256', "<name>@<version>:<integrity>",
   { key, format: 'der', type: 'spki' }, sig)`. Any valid → OK; none valid → **invalid**.
4. Invalid → version removed (`warnOnly`: logged). `onMissing: block` → missing versions removed too.
   All versions removed → whole package blocked, as the license and author filters already do.

Bundled keys: npm's two current public keys from `registry.npmjs.org/-/npm/v1/keys` in
`src/lib/npm-keys.ts`; `keys` in config replaces them.

Wiring: new `src/lib/signature-checker.ts`; a step in `_filterMetadata` using the existing
`_rejectedVersions` / `_removeVersions` / `recordFiltered` pattern with reason
`Invalid registry signature` (or `Missing registry signature`). Works in `filter_metadata` only:
tarball requests carry no metadata, the same as license and author filtering today.

Performance: results cached per `name@version` + integrity + signature in `LRUCache` (20000 entries);
packages with thousands of versions would otherwise verify every one on every request.

Logging: `onMissing: warn` logs one line per package (count of unsigned versions), at most every
10 minutes, like the typosquat warning.

Docs: README options, roadmap (phase 1 done, provenance stays under consideration), example YAML.

## Left to the builder
Exact README wording; tests beyond: valid, tampered integrity, wrong sig, unknown keyid, expired key
before/after expiry, no publish time, no integrity, onMissing allow/warn/block, warnOnly, keys override,
all versions removed, cache hit.
