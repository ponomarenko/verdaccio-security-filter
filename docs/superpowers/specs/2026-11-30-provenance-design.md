# Provenance attestations (presence and downgrade) — design

## Intent
npm can publish a version with a Sigstore provenance attestation that links it to the CI run that built it.
Registry signatures (`signatures`) do not help when an author account or token is stolen: npm signs such a
version honestly. A stolen token is usually used from outside the project's CI, so the new version arrives
without provenance while earlier versions had it. This feature removes such versions.

## Goals / non-goals
- Goal: remove versions that lost provenance after the package started publishing with it ("downgrade").
- Goal: optionally warn about or block packages that never had provenance.
- Goal: no network, no new dependency; everything is read from the packument.
- Non-goal: cryptographic verification of the Sigstore bundle (stays under consideration).
- Non-goal: tarball requests by direct URL; the middleware has no packument (same as `signatures`).
- Anti-goal: an outage. Removing a version lets npm resolve the previous one; a package is blocked only
  when every version is rejected.

## Approaches
- **A. Presence and downgrade from the packument (chosen)** — stateless, cheap, catches the stolen-token case.
- B. Full Sigstore verification — strongest, but needs the `sigstore` dependency and registry requests on
  the request path.
- C. Remember per package whether provenance was seen — needs persistent state and catches nothing more,
  because old attestations in the registry are immutable.

## Design
Config:
```yaml
provenance:
  enabled: true
  onDowngrade: block   # allow | warn | block (default block)
  onMissing: allow     # allow | warn | block (default allow): packages that never had provenance
```

- A version has provenance when `dist.attestations.provenance.predicateType` starts with
  `https://slsa.dev/provenance/`.
- The baseline is the earliest publish time (`pkg.time[version]`) among versions with provenance.
- Downgrade: a version without provenance published after the baseline. A version without a publish time
  is treated as published after the baseline, and a provenance version without a publish time moves the
  baseline to the very beginning (fail towards checking).
- A version without provenance published before the baseline is old history and is kept.
- Missing: the package has no version with provenance at all; `onMissing` applies to every version.
- `block` removes the versions (`recordFiltered`); if nothing is left, the whole package is blocked
  (`recordBlock`, `_blockedPackage`). `warn` logs once per package per `WARN_REPEAT_MS`.
- Runs as step "3c" in `filter_metadata`, after registry signatures; dry-run, metrics and webhook work
  through the existing paths. Whitelisted packages skip the check like other checks.
- Docs: README options, roadmap (provenance presence done, Sigstore verification under consideration),
  `examples/high-security.yaml`.

## Calls made by the builder
- Publish time, not semver order, defines "after": a hijacked release can carry any version number.
- Backports published from another pipeline after the baseline count as downgrades; the whitelist is the
  escape hatch. Comparing within a major version was considered and left out for simplicity.

## Left to the builder
Exact log wording; tests: provenance on all versions, downgrade after baseline, version before baseline
without provenance kept, no publish time, all versions removed, onMissing allow/warn/block,
onDowngrade allow/warn, non-SLSA predicate type, disabled checker; e2e that Verdaccio keeps
`dist.attestations` from the uplink.
