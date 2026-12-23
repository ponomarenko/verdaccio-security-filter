---
title: "You blocked the bad npm version. npm ci installs it anyway."
published: false
description: "Hiding a version from package metadata does not stop npm ci. Here is why, how to test your own registry proxy, and three ways around it that you should close."
tags: npm, security, node, devops
---

You run a private npm registry in front of npmjs.org. A package gets compromised, you add the bad version to the blocklist, and you check:

```
$ npm view lodash@4.17.19 version --registry http://localhost:4873
npm error code E404
npm error 404 No match found for version 4.17.19
```

Gone. Then a CI job runs with last week's lockfile:

```
$ npm ci --registry http://localhost:4873
added 1 package in 332ms

$ node -p "require('lodash/package.json').version"
4.17.19
```

Both outputs come from the same registry with the same rule. (`lodash@4.17.19` is not malware. It is an old version that is safe to test with.)

## Why it happens

A registry answers two kinds of requests:

1. **Metadata**, `GET /lodash`: the list of versions, tags and tarball URLs.
2. **Tarballs**, `GET /lodash/-/lodash-4.17.19.tgz`: the code itself.

`npm install lodash` needs the first to choose a version. If the filter removed the version from the list, npm cannot choose it.

`npm ci` has nothing to choose. The lockfile already holds the exact version, the URL and the hash. This is the only request it made for the package in my test:

```
200  GET /lodash/-/lodash-4.17.19.tgz
```

It never asked for the metadata, so a filter that only edits metadata never had a say. The integrity hash does not help either. It proves you got the same bytes as when the lockfile was written, and those are the bytes you now want to block.

## When this matters

On September 8, 2025, attackers published malicious versions of `chalk`, `debug` and other popular packages. They were live for [roughly two hours](https://www.paloaltonetworks.com/blog/cloud-security/npm-supply-chain-attack/).

Suppose someone on your team updated dependencies in those two hours:

- The bad version is now in a lockfile, perhaps already merged.
- Your proxy has cached the tarball, because that is its job.
- npm removes the version, and you block it in your proxy.
- Every CI job with that lockfile still asks your proxy for the tarball by name.

The cached copy outlives the cleanup on npmjs.org.

## What I measured

I maintain [`verdaccio-security-filter`](https://github.com/ponomarenko/verdaccio-security-filter), a plugin for the [Verdaccio](https://verdaccio.org/) registry, so I am not neutral here. I compared it with Verdaccio's built-in [`package-filter`](https://www.npmjs.com/package/@verdaccio/package-filter). Both had one rule: block `lodash@4.17.19`. I ran `npm ci` with a clean npm cache, like a fresh CI runner.

| Verdaccio 7.2.0 | Built-in filter | `verdaccio-security-filter` |
|---|---|---|
| Tarball not cached by the proxy | 404 | 403 |
| Tarball already cached by the proxy | **installed** | 403 |

This is documented behaviour, not a hidden bug. The built-in filter's README says: "Tarballs already downloaded or cached are not affected." On Verdaccio 6.11.4 the same test returned 404 in both cases, so check the version you run.

## Test your own registry

This takes a minute and works with any proxy, not only Verdaccio:

1. Download a harmless old version through the proxy, so that it is cached.
2. Block that version.
3. Request the tarball directly:

```bash
curl -s -o /dev/null -w '%{http_code}\n' \
  http://localhost:4873/lodash/-/lodash-4.17.19.tgz
```

`200` means your blocklist hides the version but does not block it. The tarball path differs between products: copy it from the `resolved` field of a lockfile.

## Fix the proxy

**Right now, during an incident:** delete the cached tarball as well as blocking the version. In Verdaccio's default storage it is `<storage>/lodash/lodash-4.17.19.tgz`. With the file gone, the built-in filter answered 404.

**Permanently:** enforce the rules on the tarball route too. In my plugin, one part filters the metadata and a middleware checks every tarball request. If a tarball is requested and there is no recent decision for that package, the middleware loads the metadata first and runs the same checks. That costs one metadata load per package every five minutes during `npm ci`.

The configuration is the same block for both parts:

```yaml
filters:
  security-filter: &security-filter
    blockedVersions:
      - "lodash@4.17.19"

middlewares:
  security-filter: *security-filter
```

Now the same `npm ci` fails, and the developer can see why:

```
npm error 403 403 Forbidden - GET http://localhost:4873/lodash/-/lodash-4.17.19.tgz - Package blocked by security filter: Exact version match in blocklist
```

## Two bypasses no proxy can fix

In both of these the request never reaches your registry. My plugin does not stop them either.

**The local npm cache.** If a machine has already downloaded the tarball, `npm ci` takes it from npm's own cache. In my test the blocked version installed without an error. CI systems that restore `~/.npm` between jobs have the same problem. After an incident, run `npm cache clean --force` on developer machines and change the CI cache key.

**Lockfile URLs that point at another host.** By default npm rewrites `resolved` URLs to your registry only when they start with `https://registry.npmjs.org`. I changed the host in the lockfile to `registry.yarnpkg.com`, and npm downloaded the blocked version from there, straight past the proxy. One line in `.npmrc` sends those requests to your registry:

```ini
replace-registry-host=always
```

With it, the plugin blocked the install. A lockfile or `.npmrc` can be changed in a pull request, so the stronger control is to deny CI runners direct access to public registries.

## Checklist

- [ ] A blocked version returns 403 or 404 for its **tarball**, even when it is cached
- [ ] `replace-registry-host=always` is set where you use a proxy
- [ ] CI runners cannot reach public registries directly
- [ ] The incident runbook includes the proxy's storage, developers' npm caches and CI caches
- [ ] You search lockfiles for the bad version, because blocking it does not remove it from them

To see the blocking work, there is a [Docker demo](https://github.com/ponomarenko/verdaccio-security-filter/tree/main/examples/docker) that starts with one command.

---

*Tested in December 2026 with npm 11.19, Verdaccio 7.2.0 with `package-filter` 14.0.0-next-9.73, Verdaccio 6.11.4 with `package-filter` 13.3.0, and `verdaccio-security-filter` 1.10.1. I did not test pnpm or Yarn.*
