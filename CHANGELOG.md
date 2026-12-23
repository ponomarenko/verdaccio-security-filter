# Changelog

## [1.11.0](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.10.1...v1.11.0) (2026-12-23)


### Features

* add cveCheck.url and document proxies and closed networks ([#126](https://github.com/ponomarenko/verdaccio-security-filter/issues/126)) ([219c1b3](https://github.com/ponomarenko/verdaccio-security-filter/commit/219c1b3a88efde6ea686206b8d4b706ec250dfd1))

## [1.10.1](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.10.0...v1.10.1) (2026-12-23)


### Bug Fixes

* warn when checks are set under middlewares only, correct the documented configs ([#120](https://github.com/ponomarenko/verdaccio-security-filter/issues/120)) ([ee09374](https://github.com/ponomarenko/verdaccio-security-filter/commit/ee09374673d925b9e0ab03a864c962c6e26aeb00))

## [1.10.0](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.9.1...v1.10.0) (2026-12-03)


### Features

* name the check that removed a version in the tarball 403 ([#112](https://github.com/ponomarenko/verdaccio-security-filter/issues/112)) ([dae0dc6](https://github.com/ponomarenko/verdaccio-security-filter/commit/dae0dc68264c8e31162f1ccbdf07adbdfdce2409))

## [1.9.1](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.9.0...v1.9.1) (2026-12-01)


### Bug Fixes

* refuse tarballs of versions removed by filter_metadata ([#107](https://github.com/ponomarenko/verdaccio-security-filter/issues/107)) ([a4fe26c](https://github.com/ponomarenko/verdaccio-security-filter/commit/a4fe26c7614c93fc282ca29327f3891e37347620))

## [1.9.0](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.8.0...v1.9.0) (2026-11-30)


### Features

* sign webhook requests and send warn-only decisions ([#105](https://github.com/ponomarenko/verdaccio-security-filter/issues/105)) ([570bdc1](https://github.com/ponomarenko/verdaccio-security-filter/commit/570bdc1c8e062e4fb4611900390606a614015aa0))

## [1.8.0](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.7.0...v1.8.0) (2026-11-30)


### Features

* detect npm provenance downgrades ([#103](https://github.com/ponomarenko/verdaccio-security-filter/issues/103)) ([e3af063](https://github.com/ponomarenko/verdaccio-security-filter/commit/e3af0638e03772ce89b4303a7f031175300b112f))

## [1.7.0](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.6.1...v1.7.0) (2026-11-29)


### Features

* verify npm registry signatures ([#99](https://github.com/ponomarenko/verdaccio-security-filter/issues/99)) ([1ba8ea3](https://github.com/ponomarenko/verdaccio-security-filter/commit/1ba8ea34cd73156ba0dcf7127f95e5c64def8190))

## [1.6.1](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.6.0...v1.6.1) (2026-11-29)


### Bug Fixes

* show the typosquat target in security.rules and warn once per package ([#97](https://github.com/ponomarenko/verdaccio-security-filter/issues/97)) ([b889d48](https://github.com/ponomarenko/verdaccio-security-filter/commit/b889d48e0517687b927987ad68698f78d1113e3d))

## [1.6.0](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.5.1...v1.6.0) (2026-11-29)


### Features

* typosquatting detection ([#93](https://github.com/ponomarenko/verdaccio-security-filter/issues/93)) ([c60b53d](https://github.com/ponomarenko/verdaccio-security-filter/commit/c60b53dc1b9a57a8cc43cdc12e91bc0e85978c3e))

## [1.5.1](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.5.0...v1.5.1) (2026-11-16)


### Bug Fixes

* improve npm package description and keywords for discoverability ([#84](https://github.com/ponomarenko/verdaccio-security-filter/issues/84)) ([7f844fe](https://github.com/ponomarenko/verdaccio-security-filter/commit/7f844fea59778df35820ff89730073ce50cf9dd6))

## [1.5.0](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.4.4...v1.5.0) (2026-11-16)


### Features

* add webhook notifications for block events ([#82](https://github.com/ponomarenko/verdaccio-security-filter/issues/82)) ([a609664](https://github.com/ponomarenko/verdaccio-security-filter/commit/a609664b53c512a7988c5fabcac0ef9837d0a5be))

## [1.4.4](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.4.3...v1.4.4) (2026-11-10)


### Bug Fixes

* **cve:** treat malicious-package reports as critical and unscored v4 records as high ([#79](https://github.com/ponomarenko/verdaccio-security-filter/issues/79)) ([3e2e62c](https://github.com/ponomarenko/verdaccio-security-filter/commit/3e2e62c35af538985bdfbe8a95c4ec0c4494c4ad)), closes [#59](https://github.com/ponomarenko/verdaccio-security-filter/issues/59)

## [1.4.3](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.4.2...v1.4.3) (2026-11-10)


### Bug Fixes

* route checker logs through the plugin logger and stop repeating metrics events ([#77](https://github.com/ponomarenko/verdaccio-security-filter/issues/77)) ([a87b5a3](https://github.com/ponomarenko/verdaccio-security-filter/commit/a87b5a3000de04507e813166bc9146fb66591630))

## [1.4.2](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.4.1...v1.4.2) (2026-11-10)


### Bug Fixes

* **license:** apply licenses.blocked and requireLicense without an allow-list ([#74](https://github.com/ponomarenko/verdaccio-security-filter/issues/74)) ([5740e75](https://github.com/ponomarenko/verdaccio-security-filter/commit/5740e758a6aea816027d7e4b9a2146fef12d99d3)), closes [#68](https://github.com/ponomarenko/verdaccio-security-filter/issues/68)

## [1.4.1](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.4.0...v1.4.1) (2026-11-09)


### Bug Fixes

* answer 403 with the reason for every blocked package ([#72](https://github.com/ponomarenko/verdaccio-security-filter/issues/72)) ([443f7f6](https://github.com/ponomarenko/verdaccio-security-filter/commit/443f7f62764e5e508a1192e3afa1e65d38467cbc)), closes [#64](https://github.com/ponomarenko/verdaccio-security-filter/issues/64)

## [1.4.0](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.3.12...v1.4.0) (2026-11-09)


### Features

* add dry-run mode ([#70](https://github.com/ponomarenko/verdaccio-security-filter/issues/70)) ([7d260bf](https://github.com/ponomarenko/verdaccio-security-filter/commit/7d260bf241f9aece68322e84debade0826bcd334)), closes [#55](https://github.com/ponomarenko/verdaccio-security-filter/issues/55)

## [1.3.12](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.3.11...v1.3.12) (2026-11-09)


### Bug Fixes

* **filter:** check license and author on every version ([#67](https://github.com/ponomarenko/verdaccio-security-filter/issues/67)) ([71a0d48](https://github.com/ponomarenko/verdaccio-security-filter/commit/71a0d48ce3aa5a88b208455cb6a7b24e6ad5377f)), closes [#54](https://github.com/ponomarenko/verdaccio-security-filter/issues/54) [#56](https://github.com/ponomarenko/verdaccio-security-filter/issues/56)

## [1.3.11](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.3.10...v1.3.11) (2026-11-09)


### Bug Fixes

* **whitelist:** apply whitelist.versions to metadata, not only tarballs ([#65](https://github.com/ponomarenko/verdaccio-security-filter/issues/65)) ([07b9474](https://github.com/ponomarenko/verdaccio-security-filter/commit/07b947479a6a15fbe71b12996736be5479493187)), closes [#53](https://github.com/ponomarenko/verdaccio-security-filter/issues/53)

## [1.3.10](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.3.9...v1.3.10) (2026-11-09)


### Bug Fixes

* **middleware:** exact tarball versions, version rules in metadata, safe patterns ([#47](https://github.com/ponomarenko/verdaccio-security-filter/issues/47)) ([d1774d6](https://github.com/ponomarenko/verdaccio-security-filter/commit/d1774d6ea8f5adf7e52efb4b8ee3e7dc8d43a3bc))

## [1.3.9](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.3.8...v1.3.9) (2026-11-09)


### Performance Improvements

* **cve:** query OSV once per package and cache per package ([#46](https://github.com/ponomarenko/verdaccio-security-filter/issues/46)) ([8b244a0](https://github.com/ponomarenko/verdaccio-security-filter/commit/8b244a0b1592157d45a13e014f34b6a5707fdf79))

## [1.3.8](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.3.7...v1.3.8) (2026-11-09)


### Bug Fixes

* **cve:** detect severity from CVSS vectors and filter only vulnerable versions ([#40](https://github.com/ponomarenko/verdaccio-security-filter/issues/40)) ([825ec99](https://github.com/ponomarenko/verdaccio-security-filter/commit/825ec99b59640366433f4cdc9285d3de0a0a3384)), closes [#38](https://github.com/ponomarenko/verdaccio-security-filter/issues/38)

## [1.3.7](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.3.6...v1.3.7) (2026-11-02)


### Bug Fixes

* **middleware:** skip non-read requests and Verdaccio API paths ([#43](https://github.com/ponomarenko/verdaccio-security-filter/issues/43)) ([8f68f06](https://github.com/ponomarenko/verdaccio-security-filter/commit/8f68f0638121da3bbb1b3515ffb911606dfa0bfd)), closes [#31](https://github.com/ponomarenko/verdaccio-security-filter/issues/31)

## [1.3.6](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.3.5...v1.3.6) (2026-11-02)


### Bug Fixes

* **middleware:** decode URL-encoded scoped package names ([#41](https://github.com/ponomarenko/verdaccio-security-filter/issues/41)) ([319b69a](https://github.com/ponomarenko/verdaccio-security-filter/commit/319b69a263f954d6a929b4ec92195830f6c09e40)), closes [#30](https://github.com/ponomarenko/verdaccio-security-filter/issues/30)

## [1.3.5](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.3.4...v1.3.5) (2026-02-18)


### Bug Fixes

* **filter:** wire checkVersionAge into filter_metadata for minVersionAgeDays ([#36](https://github.com/ponomarenko/verdaccio-security-filter/issues/36)) ([bc10561](https://github.com/ponomarenko/verdaccio-security-filter/commit/bc10561daac3939cdcbd51decb0781a23a95069b)), closes [#29](https://github.com/ponomarenko/verdaccio-security-filter/issues/29)

## [1.3.4](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.3.3...v1.3.4) (2026-02-18)


### Bug Fixes

* **deps:** pin qs to 6.14.2 to fix CVE-2025-15284 ([#33](https://github.com/ponomarenko/verdaccio-security-filter/issues/33)) ([29b5e3a](https://github.com/ponomarenko/verdaccio-security-filter/commit/29b5e3a3a99700591f732b2972dcd4c9e127bdb5))

## [1.3.3](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.3.2...v1.3.3) (2026-01-02)


### Bug Fixes

* resolve high-severity DoS vulnerability in qs dependency ([#26](https://github.com/ponomarenko/verdaccio-security-filter/issues/26)) ([d54300b](https://github.com/ponomarenko/verdaccio-security-filter/commit/d54300be77f707f22f21f673a109e71cba416f5d))

## [1.3.2](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.3.1...v1.3.2) (2025-12-29)


### Performance Improvements

* optimize package size by 34% ([#24](https://github.com/ponomarenko/verdaccio-security-filter/issues/24)) ([a75b7a4](https://github.com/ponomarenko/verdaccio-security-filter/commit/a75b7a4162a27037a24d6820609adf85d35e9969))

## [1.3.1](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.3.0...v1.3.1) (2025-12-29)


### Bug Fixes

* resolve critical memory leaks causing heap exhaustion ([#22](https://github.com/ponomarenko/verdaccio-security-filter/issues/22)) ([ffaaabc](https://github.com/ponomarenko/verdaccio-security-filter/commit/ffaaabc6039069add1de574faf429f10219f363e))

## [1.3.0](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.2.0...v1.3.0) (2025-12-22)


### Features

* add author and region-based package filtering ([#19](https://github.com/ponomarenko/verdaccio-security-filter/issues/19)) ([64597b8](https://github.com/ponomarenko/verdaccio-security-filter/commit/64597b8495272374dbba877b8de5e31c454b21d0))

## [1.2.0](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.1.0...v1.2.0) (2025-12-13)


### Features

* enable release-please automation ([c5153f0](https://github.com/ponomarenko/verdaccio-security-filter/commit/c5153f0d1ab6c0d1a6241386b59355d777571a19))


### Bug Fixes

* add provenance for npm trusted publishing ([9c73e9a](https://github.com/ponomarenko/verdaccio-security-filter/commit/9c73e9a10075ae43eb1343bda0dbe81353db8da1))
* configure OIDC permissions for npm publishing ([120b058](https://github.com/ponomarenko/verdaccio-security-filter/commit/120b05815f6f52a376a47c9d39fbd60f5f4c65f6))
* remove needs dependency in publish job ([dc4561d](https://github.com/ponomarenko/verdaccio-security-filter/commit/dc4561d3fa0668de6b079560c26f6fd1b61f00fb))
* revert codecov action to v5 ([449c815](https://github.com/ponomarenko/verdaccio-security-filter/commit/449c8151418abb7beb7be0ed7d50ecbe1444ea69))

## [1.1.0](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.0.6...v1.1.0) (2025-12-13)


### Features

* implement high-priority improvements for production readiness ([#16](https://github.com/ponomarenko/verdaccio-security-filter/issues/16)) ([afa174c](https://github.com/ponomarenko/verdaccio-security-filter/commit/afa174c841b2c1823dfc907e81316d2f3075b9aa))

## [1.0.6](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.0.5...v1.0.6) (2025-12-13)


### Bug Fixes

* add NPM_TOKEN for initial package publication ([d694418](https://github.com/ponomarenko/verdaccio-security-filter/commit/d694418df1106e250dbc21550dee35bc71d14aee))

## [1.0.5](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.0.4...v1.0.5) (2025-12-13)


### Bug Fixes

* add provenance flag for OIDC publishing ([089c8fb](https://github.com/ponomarenko/verdaccio-security-filter/commit/089c8fb58ac4d3ee6dbd3452c85213144b73cb97))

## [1.0.4](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.0.3...v1.0.4) (2025-12-13)


### Bug Fixes

* consolidate workflow permissions and add public access flag ([#10](https://github.com/ponomarenko/verdaccio-security-filter/issues/10)) ([9f00dc8](https://github.com/ponomarenko/verdaccio-security-filter/commit/9f00dc824e9ee21abb6e3c82ac99e36a440881b0))

## [1.0.3](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.0.2...v1.0.3) (2025-12-13)


### Bug Fixes

* update jws dependency to resolve security vulnerability ([#8](https://github.com/ponomarenko/verdaccio-security-filter/issues/8)) ([99ddcee](https://github.com/ponomarenko/verdaccio-security-filter/commit/99ddceeb95e5e513067991b6803ce1cd7a4c7a69))

## [1.0.2](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.0.1...v1.0.2) (2025-12-13)


### Bug Fixes

* add npm token and dual registry publishing support ([#5](https://github.com/ponomarenko/verdaccio-security-filter/issues/5)) ([d09157f](https://github.com/ponomarenko/verdaccio-security-filter/commit/d09157fa7ae99734b30656ef6fcd5ce7af9f0c41))

## [1.0.1](https://github.com/ponomarenko/verdaccio-security-filter/compare/v1.0.0...v1.0.1) (2025-12-13)


### Bug Fixes

* remove NPM_TOKEN for OIDC authentication ([#3](https://github.com/ponomarenko/verdaccio-security-filter/issues/3)) ([28a234c](https://github.com/ponomarenko/verdaccio-security-filter/commit/28a234cb0396cfff9b7c49e067ad8fd26fffab93))

## 1.0.0 (2025-12-13)


### Features

* add publish workflow for automated package publishing on release ([f6e3d14](https://github.com/ponomarenko/verdaccio-security-filter/commit/f6e3d14ecc860e64e33246affea1a45b3b518377))
* implement comprehensive security filtering system with dual-layer protection ([d17887c](https://github.com/ponomarenko/verdaccio-security-filter/commit/d17887cd2f37e8461c70de588e8cf66defee1906))
* initialize verdaccio-customname plugin with basic structure ([1ef2bcf](https://github.com/ponomarenko/verdaccio-security-filter/commit/1ef2bcf4dda879cd0d7f01a3c4a3040e24675ba8))
* refactor verdaccio plugin to implement security filtering ([97b78de](https://github.com/ponomarenko/verdaccio-security-filter/commit/97b78de8b401fc65e55749fc81131f5bb5534e6b))


### Bug Fixes

* add id-token permission to publish job in workflow ([41e5762](https://github.com/ponomarenko/verdaccio-security-filter/commit/41e576269c6581a2e385f3835e022dfbbc160f58))
* downgrade Node.js version to 22.x in workflow for compatibility ([2935480](https://github.com/ponomarenko/verdaccio-security-filter/commit/293548055da42f36eea22078abd586c09a8886bc))
* remove deprecated npm publish workflow file ([032a29f](https://github.com/ponomarenko/verdaccio-security-filter/commit/032a29facdae6539b2dae7887b85f8d313fa39eb))
* update author information and repository URLs in package.json ([8bdb090](https://github.com/ponomarenko/verdaccio-security-filter/commit/8bdb09055bec85c68aad504e08d4cdace1e73298))
* update metadata validation to remove version check ([36d4160](https://github.com/ponomarenko/verdaccio-security-filter/commit/36d4160ecaad445e4a15864f6889b449851d2111))
* update package name to include scope in package.json and package-lock.json ([62e01cb](https://github.com/ponomarenko/verdaccio-security-filter/commit/62e01cbeb0c1373fab22948fd3b4f4fc7b117984))
* update package name to remove scope and adjust Node.js version in workflows ([25932cf](https://github.com/ponomarenko/verdaccio-security-filter/commit/25932cfaf7c627bddd4b4e647ce50ef41d701b24))
* update repository URL format in package.json and remove unused globals dependency from package-lock.json ([ef3d38a](https://github.com/ponomarenko/verdaccio-security-filter/commit/ef3d38a5d024943a6dde43f112d93d723da17fa7))
* update workflow name and enhance npm publish command with provenance and access options ([2ab4fba](https://github.com/ponomarenko/verdaccio-security-filter/commit/2ab4fbaec0fbca4ff0fc709431ec5fefe0880ac4))
* update workflow name and streamline publish job steps ([5e5467b](https://github.com/ponomarenko/verdaccio-security-filter/commit/5e5467b40138dfce11c95fa2dc26fe238f4df2d7))
* update workflow trigger to 'created' and streamline npm publish steps ([69696a6](https://github.com/ponomarenko/verdaccio-security-filter/commit/69696a6149d726eee5a4cb51af1991d4e794d90b))
* use PAT_TOKEN for release-please to enable PR creation ([#1](https://github.com/ponomarenko/verdaccio-security-filter/issues/1)) ([0eb3245](https://github.com/ponomarenko/verdaccio-security-filter/commit/0eb324596a0c809fae417b17cfd63189a948d34b))

## [1.0.0](https://github.com/ponomarenko/verdaccio-security-filter/compare/v0.0.0...v1.0.0) (2025-01-15)


### Features

* implement comprehensive security filtering system with dual-layer protection ([d17887c](https://github.com/ponomarenko/verdaccio-security-filter/commit/d17887c))
* add publish workflow for automated package publishing on release ([f6e3d14](https://github.com/ponomarenko/verdaccio-security-filter/commit/f6e3d14))


### Continuous Integration

* improve npm publishing workflow and package configuration ([bc8cb57](https://github.com/ponomarenko/verdaccio-security-filter/commit/bc8cb57))


### Bug Fixes

* update workflow name and streamline publish job steps ([5e5467b](https://github.com/ponomarenko/verdaccio-security-filter/commit/5e5467b))
* remove deprecated npm publish workflow file ([032a29f](https://github.com/ponomarenko/verdaccio-security-filter/commit/032a29f))
