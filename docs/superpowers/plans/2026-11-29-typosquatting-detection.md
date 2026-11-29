# Typosquatting Detection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Block packages whose name is one typo away from a popular or protected package.

**Architecture:** A `TyposquatChecker` in `src/lib/` compares a name against a bundled top-1000 list plus `protectedNames` using optimal-string-alignment distance. The plugin calls it in `_filterMetadata` (step 6) and `_checkPackageBlock`.

**Tech Stack:** TypeScript (CommonJS, ES6 target), Jest, `npm-high-impact` (devDependency, generator only).

**Spec:** `docs/superpowers/specs/2026-11-29-typosquatting-design.md`

## Global Constraints
- Defaults: `enabled: false`, `maxDistance: 1`, `minLength: 5`, `protectedNames: []`, `ignore: []`, `warnOnly: false`.
- Block reason text: `Possible typosquat of "<target>" (distance <n>)`.
- No runtime dependency and no network on the request path.
- Popular list is a `.ts` module (`package.json` `files` ships only `build/**/*.js`).

## Review Focus
- Scoped names (`@scope/lodahs`): compared as the full name; a popular scoped target (`@types/node`) is matched only by full name. Test: `@types/nod` flags, `@acme/lodahs` does not.
- Uppercase input: npm names are lowercase; compare lowercased. Test: `Lodahs` flags.
- A protected name that is also in `ignore`: `ignore` wins for the candidate only. Test.
- Middleware path with no metadata (`_checkPackageBlock`): must block on name alone. Test via plugin.
- `dryRun: true`: logs, serves untouched. Covered by existing dry-run path; one plugin test.

---

### Task 1: Popular list generator
**Files:** Create `scripts/update-popular-packages.mjs`, `src/lib/popular-packages.ts`; Modify `package.json` (devDependency `npm-high-impact`, script `update:popular`).

**Produces:** `export const POPULAR_PACKAGES: readonly string[]` (1000 targets) and `KNOWN_PACKAGES: readonly string[]` (all npmHighImpact names, exemptions).

- [ ] Add devDependency, write script: import `npmTopDownloads` from `npm-high-impact`, take first 1000, write the module.
- [ ] Run `npm run update:popular`; expect a file with 1000 entries including `lodash`, `express`.
- [ ] Commit `chore: add popular npm package list for typosquat detection`.

### Task 2: TyposquatChecker
**Files:** Create `src/lib/typosquat-checker.ts`, `tests/typosquat-checker.test.ts`; Modify `src/types.ts` (add `TyposquatConfig`, `typosquatting?: TyposquatConfig` on `SecurityConfig`).

**Produces:**
- `new TyposquatChecker(config?: TyposquatConfig, popular: readonly string[] = POPULAR_PACKAGES, known: readonly string[] = KNOWN_PACKAGES)`
- `check(name: string): { allowed: boolean; reason?: string; target?: string; distance?: number; warnOnly?: boolean }`
- `getSummary(): { enabled: boolean; maxDistance: number; minLength: number; targets: number; warnOnly: boolean }`

- [ ] Tests (with `popular = ['lodash','express','react','@types/node']`): `lodahs`→blocked, target `lodash`, distance 1, exact reason text; `expres`, `lodashh`, `lodas` blocked; `react`/`lodash` allowed (are targets); `preact` allowed when `preact` is in the popular list; `reac` allowed (< minLength); `ignore:['lodahs']` allowed; `protectedNames:['acme-core']` makes `acme-cor` blocked; `warnOnly` → `allowed: true, warnOnly: true` with reason; disabled → allowed; `@types/nod` blocked, `@acme/lodahs` allowed; `Lodahs` blocked; `maxDistance: 2` blocks `lodaxx` (two substitutions) while default does not.
- [ ] Run `npx jest tests/typosquat-checker.test.ts` → FAIL.
- [ ] Implement: lowercase; skip rules per spec; length prefilter `|a-b| <= maxDistance`; OSA distance with early exit when row min > maxDistance.
- [ ] Run → PASS. Commit `feat: add typosquat checker`.

### Task 3: Plugin wiring + docs
**Files:** Modify `src/index.ts` (construct checker, features list `typosquat-detection`, step 6 in `_filterMetadata`, check in `_checkPackageBlock`, export), `tests/index.test.ts`, `README.md`, `examples/high-security.yaml`.

**Consumes:** `TyposquatChecker.check` from Task 2.

- [ ] Plugin tests: filter_metadata of `lodahs` with `typosquatting.enabled` returns blocked package with the reason; `warnOnly` serves package; `dryRun` serves package untouched; middleware `_checkPackageBlock('lodahs')` → `{ blocked: true }`.
- [ ] Run → FAIL; implement mirroring the author-filter block (`recordBlock(name,'*',reason)`, `_blockedPackage`). Run → PASS.
- [ ] README: config section (options table), roadmap item → Done, fix line "dry run mode (planned)". Example YAML block.
- [ ] `npm test && npm run lint && npm run build` all green. Commit `feat: typosquatting detection`.
