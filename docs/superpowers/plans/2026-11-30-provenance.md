# Provenance Attestations Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remove versions that lost npm provenance after a package started publishing with it, and optionally warn about or block packages without provenance.

**Architecture:** A stateless `ProvenanceChecker` classifies every version of a packument as `present`, `downgrade` or `missing`. `filter_metadata` runs it as step "3c" after registry signatures and removes, warns or blocks with the same mechanics as step "3b".

**Tech Stack:** TypeScript, Jest/ts-jest, Verdaccio 7 e2e suite.

**Spec:** `docs/superpowers/specs/2026-11-30-provenance-design.md`

## Global Constraints
- No new dependency, no network requests.
- Config key `provenance`: `enabled`, `onDowngrade: 'allow'|'warn'|'block'` (default `block`), `onMissing: 'allow'|'warn'|'block'` (default `allow`).
- Provenance = `dist.attestations.provenance.predicateType` starts with `https://slsa.dev/provenance/`.
- Reasons, verbatim: `Provenance downgrade` and `Missing provenance`.
- Code comments in English only.

## Review Focus
- Provenance versions without a publish time: the baseline becomes `-Infinity`, so every version without provenance is a downgrade (fail towards checking). Test in Task 1.
- A version without provenance published before the baseline (history before CI publishing): kept. Test in Task 1.
- `predicateType` that is not SLSA (e.g. the npm publish attestation): counts as no provenance. Test in Task 1.
- A whitelisted package (`whitelist.packages` / `patterns`) with a downgrade: kept. Test in Task 2.
- A package where every version is rejected: blocked as a whole, `security.reason` is `Provenance downgrade` or `Missing provenance`. Test in Task 2.

---

### Task 1: ProvenanceChecker

**Files:**
- Create: `src/lib/provenance-checker.ts`
- Modify: `src/types.ts` (add `ProvenanceConfig`, `provenance?: ProvenanceConfig` on `SecurityConfig`)
- Test: `tests/provenance-checker.test.ts`

**Interfaces:**
- Produces:
  - `type ProvenanceStatus = 'present' | 'downgrade' | 'missing'`
  - `interface ProvenanceResult { version: string; status: ProvenanceStatus; allowed: boolean; warn: boolean; reason?: string }`
  - `class ProvenanceChecker { constructor(config?: ProvenanceConfig); readonly enabled: boolean; check(pkg: Package): ProvenanceResult[] }`
  - `allowed` is false when the status's action is `block`; `warn` is true when it is `warn`. `reason` is `Provenance downgrade` / `Missing provenance` for those statuses.

Classification algorithm (not determined by the signature):
```
hasProvenance(v) = typeof v.dist?.attestations?.provenance?.predicateType === 'string'
                   && it starts with 'https://slsa.dev/provenance/'
time(v)          = Date.parse(pkg.time?.[v]); NaN when absent or invalid
withProvenance   = versions with hasProvenance
none             -> every version 'missing'
baseline         = min over withProvenance of (isNaN(time) ? -Infinity : time)
version without provenance: published = isNaN(time) ? +Infinity : time
                            'downgrade' if published > baseline, else 'present'
```
A version without provenance published before the baseline gets `present` (it is old history, not a downgrade).

- [ ] **Step 1: Write the failing tests** in `tests/provenance-checker.test.ts`, building packuments with a helper `pkg(versions: Record<string, { provenance?: boolean | string; time?: string }>)`:
  - `returns nothing when disabled`: `new ProvenanceChecker({ enabled: false }).enabled === false`.
  - `treats every version with provenance as present`.
  - `flags a version without provenance published after the first one with it`: 1.0.0 (2024-01-01, provenance), 2.0.0 (2024-06-01, none) → 2.0.0 `{ status: 'downgrade', allowed: false, warn: false, reason: 'Provenance downgrade' }`.
  - `keeps versions published before provenance started`: 0.9.0 (2023-01-01, none), 1.0.0 (2024-01-01, provenance) → 0.9.0 `present`, allowed.
  - `treats a version without a publish time as a downgrade`.
  - `treats every version as a downgrade when provenance versions have no publish time`.
  - `ignores a predicate type that is not SLSA provenance`: predicateType `https://github.com/npm/attestation/tree/main/specs/publish/v0.1` → `missing`.
  - `marks every version missing when the package never had provenance`, with `onMissing` `allow` (allowed, no warn), `warn` (allowed, warn), `block` (not allowed, `Missing provenance`).
  - `applies onDowngrade warn and allow`.

- [ ] **Step 2: Run** `npx jest tests/provenance-checker.test.ts` — expected FAIL (module not found).

- [ ] **Step 3: Implement** `ProvenanceConfig` (`enabled: boolean; onDowngrade?; onMissing?` with comments) and `ProvenanceChecker` per the algorithm.

- [ ] **Step 4: Run** `npx jest tests/provenance-checker.test.ts` — expected PASS; `npm run lint` and `npx tsc --noEmit` clean.

- [ ] **Step 5: Commit** `feat: classify versions by npm provenance attestations`.

### Task 2: Step 3c in filter_metadata

**Files:**
- Modify: `src/index.ts` (field, constructor, features list `'provenance'`, step 3c after 3b, export)
- Test: `tests/index.test.ts` (new `describe('provenance attestations')` after `registry signatures`)

**Interfaces:**
- Consumes: `ProvenanceChecker.check(pkg: Package): ProvenanceResult[]` from Task 1.

Step 3c, mirroring 3b:
- Skip when `!this.provenanceChecker.enabled`, or when `this.config.whitelist` is set and `this.whitelistChecker.isWhitelisted(packageName).allowed`.
- Warnings: versions with `warn` → one `PROVENANCE WARNING: <name>: <n> version(s) - <reason>` per package per `WARN_REPEAT_MS`, tracked in a new `provenanceWarnedAt` LRU (5000).
- Rejected = `!allowed`. All rejected → `PROVENANCE BLOCKED`, `recordBlock(name, '*', reason)`, `_blockedPackage(pkg, reason)` with the first rejected reason. Otherwise `PROVENANCE FILTERED` and `recordFiltered(name, versions, reason)` per reason, then `_removeVersions`.

- [ ] **Step 1: Write the failing tests:**
  - `should remove a version that lost provenance`: versions 1.0.0 (provenance), 2.0.0 (none, later) → result versions `['1.0.0']`, `recordFiltered` called with `('prov-lib', ['2.0.0'], 'Provenance downgrade')`.
  - `should block the package when every version is rejected` with `onMissing: 'block'` → `result.security` matches `{ blocked: true, reason: 'Missing provenance' }`.
  - `should keep packages without provenance by default`.
  - `should warn once per package with onMissing warn` (two calls, one warning containing `PROVENANCE WARNING`).
  - `should keep a whitelisted package` with `whitelist: { packages: ['prov-lib'], patterns: [] }`.
  - `should serve the package untouched in dry-run mode` (`expect(result).toBe(pkg)`).

- [ ] **Step 2: Run** `npx jest tests/index.test.ts -t provenance` — expected FAIL.

- [ ] **Step 3: Implement** step 3c, the `provenance` entry in the enabled-features list, and `export { ProvenanceChecker } from './lib/provenance-checker'`.

- [ ] **Step 4: Run** `npm test` — expected all PASS; lint and type check clean.

- [ ] **Step 5: Commit** `feat: remove versions that lost npm provenance`.

### Task 3: E2E and docs

**Files:**
- Modify: `tests/e2e/verdaccio.e2e.ts`, `README.md`, `examples/high-security.yaml`

- [ ] **Step 1:** In `createUplink`, add `attestations: { url, provenance: { predicateType: 'https://slsa.dev/provenance/v1' } }` to `dist` of 1.0.0 and 1.5.0 only. Add test `describe('provenance attestations')` → `it('keeps the uplink attestations through Verdaccio and removes the version without provenance')`: `startRegistry({ mode: 'blacklist', provenance: { enabled: true } })`, expect `versionsOf(await registry.get('/demo-pkg'))` to equal `['1.0.0', '1.5.0']`. (The uplink has no publish times, so 2.0.0 counts as published after the baseline; if Verdaccio dropped `attestations`, nothing would be removed and the test fails.)
- [ ] **Step 2: Run** `npm run test:e2e` — expected PASS, including the existing suites.
- [ ] **Step 3:** README: feature bullet, `### Provenance Options` section (config block, the three statuses, the whitelist escape hatch, the direct-tarball limitation), roadmap: move "Provenance attestations" to Done as "presence and downgrade", keep "Sigstore verification of provenance" under consideration. Add a `provenance` block to `examples/high-security.yaml`.
- [ ] **Step 4: Commit** `docs: document provenance attestations` (with the e2e test).
