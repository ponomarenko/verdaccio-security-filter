# Registry Signature Verification Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remove versions whose npm registry signature does not verify; log (or optionally remove) unsigned ones.

**Architecture:** A `SignatureChecker` in `src/lib/` verifies `dist.signatures` over `<name>@<version>:<integrity>` with Node `crypto` against bundled npm keys, caching results. The plugin runs it per version in `_filterMetadata` with the existing `_rejectedVersions` / `_removeVersions` pattern.

**Tech Stack:** TypeScript (CommonJS), Node `crypto`, Jest.

**Spec:** `docs/superpowers/specs/2026-11-29-registry-signatures-design.md`

## Global Constraints
- Defaults: `enabled: false`, `onMissing: 'warn'`, `warnOnly: false`, `keys`: bundled npm keys.
- Reasons: `Invalid registry signature`, `Missing registry signature`.
- Unknown `keyid` = missing, never invalid. Expired key only for versions published before `expires`.
- No network, no new dependency. Cache: `LRUCache`, 20000 entries.
- Missing-signature warning: one line per package, at most every 10 minutes.

## Review Focus
- Versions published locally to Verdaccio (no `dist.signatures`): served with default config. Test in plugin.
- A version with two signatures, one by an unknown key and one valid: valid. Checker test.
- Integrity string changed by a tamperer while the signature stays: invalid. Checker test.
- `time` missing entirely on the package and the only key is expired: missing, not invalid. Checker test.
- `dryRun: true` with an invalid version: package served untouched. Plugin test.

---

### Task 1: SignatureChecker
**Files:** Create `src/lib/npm-keys.ts`, `src/lib/signature-checker.ts`, `tests/signature-checker.test.ts`; Modify `src/types.ts` (add `RegistryKey`, `SignatureConfig`, `signatures?: SignatureConfig` on `SecurityConfig`).

**Produces:**
- `interface RegistryKey { keyid: string; key: string; expires: string | null }` (key = base64 SPKI DER)
- `NPM_REGISTRY_KEYS: readonly RegistryKey[]` — the two keys from `registry.npmjs.org/-/npm/v1/keys` (copy verbatim, with fetch date in a comment)
- `interface SignatureConfig { enabled: boolean; onMissing?: 'allow' | 'warn' | 'block'; warnOnly?: boolean; keys?: RegistryKey[] }`
- `new SignatureChecker(config?: SignatureConfig)`
- `check(name: string, data: Version, publishedAt?: string): { allowed: boolean; status: 'valid' | 'invalid' | 'missing'; reason?: string }`
  - `allowed`: valid → true; invalid → `warnOnly`; missing → `onMissing !== 'block'`; disabled → `{ allowed: true, status: 'valid' }`
- `get onMissing(): 'allow' | 'warn' | 'block'`, `get enabled(): boolean`

- [ ] Tests (keys generated in the test with `generateKeyPairSync('ec', { namedCurve: 'prime256v1' })`, SPKI DER base64; sign `name@version:integrity` with `crypto.sign('sha256', ...)`):
  valid → `{allowed:true,status:'valid'}`; tampered integrity → `status:'invalid'`, `allowed:false`, reason `Invalid registry signature`; garbage sig → invalid;
  unknown keyid only → missing; unknown + valid → valid; no `signatures` → missing with reason `Missing registry signature`; no `integrity` → missing;
  expired key, publishedAt before expiry → valid; after expiry → missing; expired key, no publishedAt → missing; `expires: null` without publishedAt → valid;
  onMissing `allow`/`warn` → allowed true, `block` → false; `warnOnly` → invalid allowed true; disabled → allowed; `keys` override replaces bundled;
  bundled keys verify the real signature of `lodash@4.17.21` (integrity + sig copied from the registry, publishedAt `2021-02-20T15:42:16.891Z`);
  second identical call does not re-verify (`jest.spyOn(crypto, 'verify')` called once).
- [ ] Run `npx jest tests/signature-checker.test.ts` → FAIL (module missing).
- [ ] Implement. Cache key: `name@version:integrity:` + joined `keyid:sig`; cache the status only.
- [ ] Run → PASS. `npm run lint` no new warnings. Commit `feat: add registry signature checker`.

### Task 2: Plugin wiring + docs
**Files:** Modify `src/index.ts` (construct, features `registry-signatures`, step in `_filterMetadata` after the license step, export), `tests/index.test.ts`, `README.md`, `examples/high-security.yaml`.

**Consumes:** `SignatureChecker.check`, `.enabled`, `.onMissing` from Task 1.

- [ ] Plugin tests (inject test keys via `signatures.keys`): one invalid version of two → removed, `recordFiltered` reason `Invalid registry signature`; all invalid → package blocked; unsigned versions with default config → kept and exactly one warning containing `unsigned` per package across two `filter_metadata` calls; `onMissing: block` → unsigned removed; `dryRun` → untouched.
- [ ] Run → FAIL; implement mirroring the license step; warning dedupe with an `LRUCache<string, number>` and a 10-minute window. Run → PASS.
- [ ] README: options table + short "what it protects against" paragraph (cache tampering; not author compromise); roadmap: phase 1 Done, provenance moved to Under consideration. Example YAML block.
- [ ] `npm test && npm run test:e2e && npm run lint && npm run build` green. Commit `feat: verify npm registry signatures`.
