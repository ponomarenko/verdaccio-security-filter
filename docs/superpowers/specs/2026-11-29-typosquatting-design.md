# Typosquatting detection — design

## Why
Roadmap item. Block packages whose name is one typo away from a popular package
(`lodahs`, `expres`) before they reach developers through Verdaccio.

## Goals / non-goals
- Goal: works out of the box, offline, no requests on the request path.
- Goal: false positives are rare and easy to override.
- Non-goal: runtime download statistics, scope-confusion or homoglyph detection.
- Anti-goal: blocking legitimate packages like `preact` (1 edit from `react`) or `mz` (from `ms`).

## Approaches
- **A. Bundled static list (chosen)** — top 1000 npm packages shipped with the plugin, plus `protectedNames` from config. Works immediately; the list goes stale and is refreshed by a script.
- B. Config-only list — minimal code, but protects nothing until configured.
- C. Runtime download stats — rejected: needs network on the request path.

## Design
Config (off by default, same shape as other checkers):
```yaml
typosquatting:
  enabled: false
  maxDistance: 1        # edits allowed; a swap of two adjacent letters counts as 1
  minLength: 5          # shorter names are not checked
  protectedNames: []    # extra targets, e.g. internal package names
  ignore: []            # names never flagged (false-positive escape hatch)
  warnOnly: false
```

Check for a package name:
1. Skip if disabled, shorter than `minLength`, in `ignore`, itself a target (popular or protected),
   or an established package (any of the ~17k `npmHighImpact` names, e.g. `preact`, which is not in the top 1000).
2. Compare with every target whose length is within `maxDistance`, using Damerau–Levenshtein
   (optimal string alignment) so `lodahs` → `lodash` is distance 1.
3. First match → block with reason `Possible typosquat of "lodash" (distance 1)`; `warnOnly` logs instead.

Wiring: new `src/lib/typosquat-checker.ts`; step 6 in `_filterMetadata` (whole package via
`_blockedPackage`, `recordBlock`) and a check in `_checkPackageBlock` so the middleware returns 403.
`dryRun`, metrics and webhook work through the existing paths.

List: `scripts/update-popular-packages.mjs` takes the top 1000 of `npmTopDownloads` from
`npm-high-impact` (MIT, devDependency, ESM-only) and writes `src/lib/popular-packages.ts`
with two exports: `POPULAR_PACKAGES` (targets) and `KNOWN_PACKAGES` (all high-impact names, exemptions)
(a `.ts` module, because `package.json` `files` ships only `build/**/*.js`).

Docs: README config section, roadmap item moved to Done, the stale "dry run mode (planned)" line fixed,
an example in `examples/high-security.yaml`.

## Left to the builder
Exact README wording; test cases beyond: transposition, insertion, deletion, short name, popular name, ignore, protectedNames, warnOnly, scoped names.
