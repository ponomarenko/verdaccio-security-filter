# Docker demo

Verdaccio 7 with `verdaccio-security-filter` in front of npmjs.org. Nothing below installs a package: the commands only read metadata.

```bash
git clone https://github.com/ponomarenko/verdaccio-security-filter.git
cd verdaccio-security-filter/examples/docker
docker compose up --build -d
```

**A typosquat is refused**, with the reason in npm's output:

```bash
npm view expres --registry http://localhost:4873
```

```
npm error code E403
npm error 403 403 Forbidden - GET http://localhost:4873/expres - Package blocked by security filter: Possible typosquat of "express" (distance 1)
```

**Vulnerable versions are gone**, so npm can only pick a clean one (the list changes as new vulnerabilities are published):

```bash
npm view lodash versions --registry http://localhost:4873
```

```
[ '4.18.0', '4.18.1' ]
```

**The tarball of a vulnerable version is refused too**, which is what stops `npm ci` with an old lockfile:

```bash
curl http://localhost:4873/lodash/-/lodash-4.17.19.tgz
```

```
{"error":"Package blocked by security filter: Version 4.17.19 was removed by the security filter: Package has 115 vulnerable version(s)", ...}
```

`docker compose logs` shows every decision. Remove the demo and its data with:

```bash
docker compose down -v
```

## Use it for real

- Change the rules in [config.yaml](./config.yaml), then run `docker compose up --build -d` again. Start with `dryRun: true` on a registry that is already in use.
- The demo lets anyone read and nobody sign up, and listens on `127.0.0.1` only. Set up [authentication](https://verdaccio.org/docs/authentication) and HTTPS before you open it to a network.
- The CVE check sends package names to [api.osv.dev](https://osv.dev/), so the container needs access to it. Behind a proxy, see [Proxies and closed networks](../../README.md#proxies-and-closed-networks).
