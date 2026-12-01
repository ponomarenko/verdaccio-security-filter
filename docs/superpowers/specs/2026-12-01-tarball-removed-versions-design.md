# Tarballs of versions removed by filter_metadata — design

## Intent
CVE, license, signature, provenance, age and author checks remove versions from the metadata only. A client
with a lockfile (`npm ci`) downloads the pinned tarball by its `resolved` URL without asking for the metadata,
so a removed version is still installed. The README already promises the opposite ("Blocks tarball downloads
of blocked versions, even if a client has stale metadata or a lockfile").

## Goals / non-goals
- Goal: a tarball of a version removed by filter_metadata is answered with 403, with or without a prior
  metadata request.
- Goal: no new option; works on Verdaccio 5–7.
- Non-goal: per-check reasons for removed versions in the 403 (a whole-package block keeps its reason).
- Anti-goal: an outage when metadata cannot be loaded; fail-open unless `errorHandling.onFilterError` is
  `fail-closed`.

## Approaches
- a. Shared cache only — misses lockfile installs, which never ask for metadata.
- b. Middleware loads metadata itself and interprets it — duplicates the filter.
- **c. Shared cache, filled on demand through Verdaccio storage (chosen)** — loading the metadata runs
  filter_metadata in the filter instance, which records what it removed.

## Design
- `filter_metadata` (not in dry-run) records `{ versions removed, at }` per package in a module-level LRU shared
  with the middleware instance, next to `filterBlocks`.
- The middleware, for a tarball whose version is known and that passed the name checks: if no decision younger
  than 5 minutes exists, it loads the metadata once — `storage.getPackageByOptions({ name, uplinksLook: true,
  requestOptions })` (Verdaccio 7) or `storage.getPackage({ name, uplinksLook: true, req, callback })`
  (Verdaccio 5–6) — and, when the filter recorded nothing (middleware-only setups), stores an empty decision so
  it does not load again within the window.
- A removed version gets 403, reason: the package block reason from `filterBlocks` if any, otherwise
  `Version <v> was removed by the security filter`; `recordBlock(name, version, reason)`.
- Load failure: log a warning; 403 only with `onFilterError: fail-closed`. Unsupported storage API: allow.
- Dry-run: no check.
- Docs: README layer 2, remove "tarball requests are not checked" notes for version checks.

## After the final review
- The decision also records the versions the filter saw; a version outside them (published after the decision)
  triggers a reload, at most once per 30 s per name and version.
- Parallel loads for one package share one promise; a failed load is not retried for 30 s.
- The metadata is loaded only after Verdaccio's `allow_access` agrees; otherwise the request goes to
  Verdaccio's route, which answers 401/403 itself.
- `filterBlocks` is cleared when a package is no longer blocked, so its old reason is not reused.
- Not done: skipping loads in middleware-only setups. The middleware cannot tell such a setup from a filter
  instance that has not run yet, and skipping would reopen the hole on a fresh start.
