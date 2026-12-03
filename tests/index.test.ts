import * as crypto from 'crypto';
import SecurityFilterPlugin from '../src/index';
import { PluginOptions } from '@verdaccio/types';

describe('SecurityFilterPlugin', () => {
    const pluginOptions = {
        config: {},
        logger: {
            error: jest.fn(),
            info: jest.fn(),
            debug: jest.fn(),
            warn: jest.fn(),
            child: jest.fn(),
            trace: jest.fn(),
            http: jest.fn(),
        },
    } as any;

    describe('constructor', () => {
        it('should initialize with default configuration', () => {
            const config = {
                mode: 'blacklist',
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);

            expect(plugin).toBeDefined();
            expect(plugin.config).toBeDefined();
            expect(plugin.logger).toBeDefined();
        });

        it('should initialize with custom logger config', () => {
            const config = {
                mode: 'whitelist',
                logger: {
                    level: 'debug',
                    enabled: true,
                },
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);

            expect(plugin.config.logger).toBeDefined();
            expect(plugin.config.logger?.level).toBe('debug');
        });

        it('should parse version range rules', () => {
            const config = {
                versionRangeRules: [
                    {
                        package: 'lodash',
                        range: '4.17.0 - 4.17.20',
                        strategy: 'block',
                        reason: 'Vulnerable',
                    },
                ],
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);

            expect(plugin).toBeDefined();
        });

        it('should initialize whitelist checker in whitelist mode', () => {
            const config = {
                mode: 'whitelist',
                whitelist: {
                    packages: ['lodash', 'express'],
                    patterns: [],
                },
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);

            expect(plugin.config.mode).toBe('whitelist');
            expect(plugin.config.whitelist).toBeDefined();
        });
    });

    describe('register_middlewares', () => {
        it('should register middleware function', () => {
            const config = {
                mode: 'whitelist',
                whitelist: {
                    packages: ['lodash'],
                    patterns: [],
                },
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);

            const app = {
                use: jest.fn(),
            } as any;

            plugin.register_middlewares(app, {} as any, {} as any);

            expect(app.use).toHaveBeenCalled();
        });

        it('should create middleware that can process requests', () => {
            const config = {
                mode: 'whitelist',
                whitelist: {
                    packages: ['lodash'],
                    patterns: [],
                },
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);

            let middlewareFunction: any;
            const app = {
                use: jest.fn((fn) => {
                    middlewareFunction = fn;
                }),
            } as any;

            plugin.register_middlewares(app, {} as any, {} as any);

            expect(middlewareFunction).toBeDefined();
            expect(typeof middlewareFunction).toBe('function');
        });
    });

    describe('middleware blocking logic', () => {
        it('should block tarball downloads for non-whitelisted packages', async () => {
            const config = {
                mode: 'whitelist',
                whitelist: {
                    packages: ['lodash'],
                    patterns: [],
                },
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);

            let middlewareFunction: any;
            const app = {
                use: jest.fn((fn) => {
                    middlewareFunction = fn;
                }),
            } as any;

            plugin.register_middlewares(app, {} as any, {} as any);

            const req = {
                method: 'GET',
                url: '/hawk/-/hawk-9.0.2.tgz',
            } as any;

            const res = {
                status: jest.fn().mockReturnThis(),
                json: jest.fn().mockReturnThis(),
                send: jest.fn(),
            } as any;

            const next = jest.fn();

            await middlewareFunction(req, res, next);

            expect(res.status).toHaveBeenCalledWith(403);
            expect(res.json).toHaveBeenCalledWith(
                expect.objectContaining({
                    error: 'Package blocked by security filter: Package is not in whitelist',
                    package: 'hawk',
                })
            );
            expect(next).not.toHaveBeenCalled();
        });

        it('should allow tarball downloads for whitelisted packages', async () => {
            const config = {
                mode: 'whitelist',
                whitelist: {
                    packages: ['lodash'],
                    patterns: [],
                },
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);

            let middlewareFunction: any;
            const app = {
                use: jest.fn((fn) => {
                    middlewareFunction = fn;
                }),
            } as any;

            plugin.register_middlewares(app, {} as any, {} as any);

            const req = {
                method: 'GET',
                url: '/lodash/-/lodash-4.17.21.tgz',
            } as any;

            const res = {
                status: jest.fn().mockReturnThis(),
                json: jest.fn().mockReturnThis(),
                send: jest.fn(),
            } as any;

            const next = jest.fn();

            await middlewareFunction(req, res, next);

            expect(res.status).not.toHaveBeenCalled();
            expect(next).toHaveBeenCalled();
        });

        it('should intercept metadata responses for blocked packages', async () => {
            const config = {
                mode: 'whitelist',
                whitelist: {
                    packages: ['lodash'],
                    patterns: [],
                },
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);

            let middlewareFunction: any;
            const app = {
                use: jest.fn((fn) => {
                    middlewareFunction = fn;
                }),
            } as any;

            plugin.register_middlewares(app, {} as any, {} as any);

            const req = {
                method: 'GET',
                url: '/hawk',
            } as any;

            const res = {
                status: jest.fn().mockReturnThis(),
                json: jest.fn(function (this: any, body: any) {
                    this._lastJsonBody = body;
                    return this;
                }),
                send: jest.fn(),
            } as any;

            const next = jest.fn();

            await middlewareFunction(req, res, next);

            // New behavior: middleware directly responds with blocked package info
            expect(res.status).toHaveBeenCalledWith(403);
            expect(res.json).toHaveBeenCalled();

            const jsonCall = res.json.mock.calls[0][0];
            expect(jsonCall.package).toBe('hawk');
            expect(jsonCall.error).toBe('Package blocked by security filter: Package is not in whitelist');
            expect(jsonCall.security).toBeDefined();
            expect(jsonCall.security.blocked).toBe(true);

            // next() should NOT be called because we sent the response
            expect(next).not.toHaveBeenCalled();
        });

        it('should decode URL-encoded scoped package names in metadata requests', async () => {
            const plugin = new SecurityFilterPlugin(
                { mode: 'whitelist', whitelist: { packages: ['lodash'], patterns: [] } } as any,
                pluginOptions
            );

            let middlewareFunction: any;
            const app = { use: jest.fn((fn) => { middlewareFunction = fn; }) } as any;
            plugin.register_middlewares(app, {} as any, {} as any);

            const res = { status: jest.fn().mockReturnThis(), json: jest.fn().mockReturnThis(), send: jest.fn() } as any;
            await middlewareFunction({ method: 'GET', url: '/@vueuse%2fmetadata?write=true' } as any, res, jest.fn());

            expect(res.json.mock.calls[0][0].package).toBe('@vueuse/metadata');
        });

        it.each([
            ['POST', '/-/verdaccio/sec/login'],
            ['PUT', '/@scope%2fname'],
            ['GET', '/-/v1/search'],
        ])('should pass through %s %s untouched', async (method, url) => {
            const plugin = new SecurityFilterPlugin(
                { mode: 'whitelist', whitelist: { packages: [], patterns: [] } } as any,
                pluginOptions
            );
            let middlewareFunction: any;
            const app = { use: jest.fn((fn) => { middlewareFunction = fn; }) } as any;
            plugin.register_middlewares(app, {} as any, {} as any);

            const res = { status: jest.fn().mockReturnThis(), json: jest.fn().mockReturnThis(), send: jest.fn() } as any;
            const next = jest.fn();
            await middlewareFunction({ method, url } as any, res, next);

            expect(next).toHaveBeenCalledWith();
            expect(res.json).not.toHaveBeenCalled();
        });

        it('should block packages by pattern', async () => {
            const config = {
                mode: 'blacklist',
                blockedPatterns: ['^evil-.*'],
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);

            let middlewareFunction: any;
            const app = {
                use: jest.fn((fn) => {
                    middlewareFunction = fn;
                }),
            } as any;

            plugin.register_middlewares(app, {} as any, {} as any);

            const req = {
                method: 'GET',
                url: '/evil-package/-/evil-package-1.0.0.tgz',
            } as any;

            const res = {
                status: jest.fn().mockReturnThis(),
                json: jest.fn().mockReturnThis(),
                send: jest.fn(),
            } as any;

            const next = jest.fn();

            await middlewareFunction(req, res, next);

            expect(res.status).toHaveBeenCalledWith(403);
            expect(res.json).toHaveBeenCalledWith(
                expect.objectContaining({
                    reason: 'Package name matches blocked pattern',
                })
            );
        });

        it('should block packages by scope', async () => {
            const config = {
                mode: 'blacklist',
                blockedScopes: ['@malicious'],
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);

            let middlewareFunction: any;
            const app = {
                use: jest.fn((fn) => {
                    middlewareFunction = fn;
                }),
            } as any;

            plugin.register_middlewares(app, {} as any, {} as any);

            const req = {
                method: 'GET',
                url: '/@malicious/package/-/package-1.0.0.tgz',
            } as any;

            const res = {
                status: jest.fn().mockReturnThis(),
                json: jest.fn().mockReturnThis(),
                send: jest.fn(),
            } as any;

            const next = jest.fn();

            await middlewareFunction(req, res, next);

            expect(res.status).toHaveBeenCalledWith(403);
            expect(res.json).toHaveBeenCalledWith(
                expect.objectContaining({
                    reason: 'Package scope not allowed',
                })
            );
        });

        it('should block specific versions', async () => {
            const config = {
                mode: 'blacklist',
                blockedVersions: ['lodash@4.17.20'],
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);

            let middlewareFunction: any;
            const app = {
                use: jest.fn((fn) => {
                    middlewareFunction = fn;
                }),
            } as any;

            plugin.register_middlewares(app, {} as any, {} as any);

            const req = {
                method: 'GET',
                url: '/lodash/-/lodash-4.17.20.tgz',
            } as any;

            const res = {
                status: jest.fn().mockReturnThis(),
                json: jest.fn().mockReturnThis(),
                send: jest.fn(),
            } as any;

            const next = jest.fn();

            await middlewareFunction(req, res, next);

            expect(res.status).toHaveBeenCalledWith(403);
            expect(res.json).toHaveBeenCalledWith(
                expect.objectContaining({
                    reason: 'Exact version match in blocklist',
                })
            );
        });
    });

    describe('filter_metadata - packageAge.minVersionAgeDays', () => {
        function makePkg(name: string, versions: Record<string, number>): any {
            const now = new Date();
            const time: Record<string, string> = {
                created: new Date(now.getTime() - 365 * 24 * 60 * 60 * 1000).toISOString(),
                modified: now.toISOString(),
            };
            const versionEntries: Record<string, any> = {};
            for (const [ver, daysAgo] of Object.entries(versions)) {
                time[ver] = new Date(now.getTime() - daysAgo * 24 * 60 * 60 * 1000).toISOString();
                versionEntries[ver] = { name, version: ver };
            }
            return {
                name,
                versions: versionEntries,
                'dist-tags': { latest: Object.keys(versions)[Object.keys(versions).length - 1] },
                time,
                _id: name,
                readme: '',
                _rev: '',
                _attachments: {},
                _distfiles: {},
                _uplinks: {},
            };
        }

        it('should keep a too-new package and report a warning in warnOnly mode', async () => {
            const plugin = new SecurityFilterPlugin({
                mode: 'blacklist',
                packageAge: { enabled: true, minPackageAgeDays: 30, warnOnly: true },
            } as any, pluginOptions);
            const warn = jest.spyOn((plugin as any).metrics, 'recordWarning');
            pluginOptions.logger.warn.mockClear();
            const pkg = makePkg('young-lib', { '1.0.0': 1 });
            pkg.time.created = pkg.time['1.0.0'];

            const result = await plugin.filter_metadata(pkg);
            await plugin.filter_metadata(pkg);
            plugin.destroy();

            expect(Object.keys(result.versions)).toEqual(['1.0.0']);
            expect(warn).toHaveBeenCalledTimes(1);
            expect(warn).toHaveBeenCalledWith('young-lib', expect.stringContaining('Package is only 1 days old'));
            expect(pluginOptions.logger.warn.mock.calls.flat().filter((m: any) => String(m).includes('AGE WARNING'))).toHaveLength(1);
        });

        it('should filter out versions newer than minVersionAgeDays', async () => {
            const config = {
                mode: 'blacklist',
                packageAge: {
                    enabled: true,
                    minPackageAgeDays: 0,
                    minVersionAgeDays: 30,
                },
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);
            // 1.0.0 is 60 days old (passes), 2.0.0 is 5 days old (fails)
            const pkg = makePkg('my-lib', { '1.0.0': 60, '2.0.0': 5 });

            const result = await plugin.filter_metadata(pkg);

            expect(result.versions['1.0.0']).toBeDefined();
            expect(result.versions['2.0.0']).toBeUndefined();
        });

        it('should remove dist-tags that point to a filtered version', async () => {
            const config = {
                mode: 'blacklist',
                packageAge: {
                    enabled: true,
                    minPackageAgeDays: 0,
                    minVersionAgeDays: 30,
                },
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);
            const pkg = makePkg('my-lib', { '1.0.0': 60, '2.0.0': 5 });
            // latest points to 2.0.0 which will be filtered
            pkg['dist-tags'] = { latest: '2.0.0', stable: '1.0.0' };

            const result = await plugin.filter_metadata(pkg);

            expect(result['dist-tags']['latest']).toBeUndefined();
            expect(result['dist-tags']['stable']).toBe('1.0.0');
        });

        it('should allow all versions when all pass minVersionAgeDays', async () => {
            const config = {
                mode: 'blacklist',
                packageAge: {
                    enabled: true,
                    minPackageAgeDays: 0,
                    minVersionAgeDays: 3,
                },
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);
            const pkg = makePkg('my-lib', { '1.0.0': 10, '1.0.1': 5 });

            const result = await plugin.filter_metadata(pkg);

            expect(result.versions['1.0.0']).toBeDefined();
            expect(result.versions['1.0.1']).toBeDefined();
        });

        it('should only warn in warnOnly mode without removing versions', async () => {
            const config = {
                mode: 'blacklist',
                packageAge: {
                    enabled: true,
                    minPackageAgeDays: 0,
                    minVersionAgeDays: 30,
                    warnOnly: true,
                },
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);
            const warn = jest.spyOn((plugin as any).metrics, 'recordWarning');
            const pkg = makePkg('my-lib', { '1.0.0': 60, '2.0.0': 1 });

            const result = await plugin.filter_metadata(pkg);

            // warnOnly: both versions should survive
            expect(result.versions['1.0.0']).toBeDefined();
            expect(result.versions['2.0.0']).toBeDefined();
            expect(warn).toHaveBeenCalledTimes(1);
            expect(warn).toHaveBeenCalledWith('my-lib', 'Version too new', ['2.0.0']);

            // The next request within the repeat window neither logs nor sends the warning again.
            pluginOptions.logger.warn.mockClear();
            await plugin.filter_metadata(makePkg('my-lib', { '1.0.0': 60, '2.0.0': 1 }));
            plugin.destroy();
            expect(warn).toHaveBeenCalledTimes(1);
            expect(pluginOptions.logger.warn.mock.calls.flat().join('\n')).not.toContain('VERSION AGE WARNING');
        });

        it('should not filter versions when minVersionAgeDays is not set', async () => {
            const config = {
                mode: 'blacklist',
                packageAge: {
                    enabled: true,
                    minPackageAgeDays: 0,
                    // no minVersionAgeDays
                },
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);
            const pkg = makePkg('my-lib', { '1.0.0': 60, '2.0.0': 1 });

            const result = await plugin.filter_metadata(pkg);

            expect(result.versions['1.0.0']).toBeDefined();
            expect(result.versions['2.0.0']).toBeDefined();
        });
    });

    describe('filter_metadata - cveCheck.autoBlock', () => {
        function makePkg(name: string, versionNames: string[]): any {
            const versionEntries: Record<string, any> = {};
            for (const ver of versionNames) {
                versionEntries[ver] = { name, version: ver };
            }
            return {
                name,
                versions: versionEntries,
                'dist-tags': { latest: versionNames[versionNames.length - 1] },
                time: {},
                _id: name,
                readme: '',
                _rev: '',
                _attachments: {},
                _distfiles: {},
                _uplinks: {},
            };
        }

        function stubCveChecker(plugin: any, vulnerableVersions: string[]): void {
            plugin.cveChecker.checkVersions = jest.fn(async (packageName: string, versions: string[]) => versions.map(version => ({
                package: packageName,
                version,
                vulnerabilities: vulnerableVersions.includes(version)
                    ? [{ id: 'GHSA-test', severity: 'high', summary: 'test', affectedVersions: [], publishedDate: '', source: 'osv' }]
                    : [],
                isVulnerable: vulnerableVersions.includes(version),
                checkedAt: new Date().toISOString(),
            })));
        }

        it('should keep vulnerable versions and report a warning when autoBlock is off', async () => {
            const plugin = new SecurityFilterPlugin({
                mode: 'blacklist',
                cveCheck: { enabled: true, autoBlock: false, severity: ['high', 'critical'] },
            } as any, pluginOptions);
            stubCveChecker(plugin, ['1.0.0']);
            const warn = jest.spyOn((plugin as any).metrics, 'recordWarning');

            const result = await plugin.filter_metadata(makePkg('cve-warn-lib', ['1.0.0', '2.0.0']));
            await plugin.filter_metadata(makePkg('cve-warn-lib', ['1.0.0', '2.0.0']));
            plugin.destroy();

            expect(Object.keys(result.versions)).toEqual(['1.0.0', '2.0.0']);
            expect(warn).toHaveBeenCalledTimes(1);
            expect(warn).toHaveBeenCalledWith('cve-warn-lib', 'Package has 1 vulnerable version(s)', ['1.0.0']);
        });

        it('should only remove the vulnerable version, keeping unaffected versions installable', async () => {
            const config = {
                mode: 'blacklist',
                cveCheck: {
                    enabled: true,
                    autoBlock: true,
                    severity: ['high', 'critical'],
                },
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);
            stubCveChecker(plugin, ['1.0.0']);

            const pkg = makePkg('my-lib', ['1.0.0', '2.0.0']);

            const result = await plugin.filter_metadata(pkg);

            expect(result.versions['1.0.0']).toBeUndefined();
            expect(result.versions['2.0.0']).toBeDefined();
        });

        it('should remove dist-tags pointing to a vulnerable version', async () => {
            const config = {
                mode: 'blacklist',
                cveCheck: {
                    enabled: true,
                    autoBlock: true,
                    severity: ['high', 'critical'],
                },
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);
            stubCveChecker(plugin, ['2.0.0']);

            const pkg = makePkg('my-lib', ['1.0.0', '2.0.0']);
            pkg['dist-tags'] = { latest: '2.0.0', stable: '1.0.0' };

            const result = await plugin.filter_metadata(pkg);

            expect(result['dist-tags']['latest']).toBeUndefined();
            expect(result['dist-tags']['stable']).toBe('1.0.0');
        });

        it('should block the whole package when every version is vulnerable', async () => {
            const config = {
                mode: 'blacklist',
                cveCheck: {
                    enabled: true,
                    autoBlock: true,
                    severity: ['high', 'critical'],
                },
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);
            stubCveChecker(plugin, ['1.0.0', '2.0.0']);
            const recordBlock = jest.spyOn((plugin as any).metrics, 'recordBlock');

            const pkg = makePkg('my-lib', ['1.0.0', '2.0.0']);

            const result: any = await plugin.filter_metadata(pkg);

            expect(result.versions).toEqual({});
            expect(result['dist-tags']).toEqual({});
            expect(result.security).toEqual(expect.objectContaining({
                blocked: true,
                vulnerableVersions: expect.arrayContaining(['1.0.0', '2.0.0']),
            }));
            expect(recordBlock).toHaveBeenCalledWith('my-lib', '*', expect.any(String));
        });

        it.each([
            ['fail-open', false],
            ['fail-closed', true],
        ])('should apply onCveCheckError=%s when the lookup fails', async (onCveCheckError, blocked) => {
            const config = {
                mode: 'blacklist',
                cveCheck: { enabled: true, autoBlock: true, severity: ['high', 'critical'] },
                errorHandling: { onCveCheckError },
            } as any;

            const plugin = new SecurityFilterPlugin(config, pluginOptions);
            (plugin as any).cveChecker.checkVersions = jest.fn().mockRejectedValue(new Error('OSV down'));

            const result: any = await plugin.filter_metadata(makePkg('my-lib', ['1.0.0', '2.0.0']));

            expect(Object.keys(result.versions)).toEqual(blocked ? [] : ['1.0.0', '2.0.0']);
            expect(!!result.security?.blocked).toBe(blocked);
        });
    });

    describe('version rules and patterns', () => {
        async function get(config: any, url: string) {
            const plugin = new SecurityFilterPlugin({ mode: 'blacklist', ...config } as any, pluginOptions);
            let middleware: any;
            plugin.register_middlewares({ use: (fn: any) => { middleware = fn; } } as any, {} as any, {} as any);
            const res = { status: jest.fn().mockReturnThis(), json: jest.fn().mockReturnThis(), send: jest.fn() } as any;
            const next = jest.fn();
            await middleware({ method: 'GET', url } as any, res, next);
            return { res, next };
        }

        it.each([
            ['foo-2@1.0.0', '/foo-2/-/foo-2-1.0.0.tgz'],
            ['pkg@1.0.0-beta-1', '/pkg/-/pkg-1.0.0-beta-1.tgz'],
            ['@scope/pkg@1.0.0+build.5', '/@scope/pkg/-/pkg-1.0.0+build.5.tgz'],
        ])('should read the tarball version exactly and block %s', async (blocked, url) => {
            const { res, next } = await get({ blockedVersions: [blocked] }, url);

            expect(res.status).toHaveBeenCalledWith(403);
            expect(next).not.toHaveBeenCalled();
        });

        it('should not block a different version of a package whose name ends in a number', async () => {
            const { res, next } = await get({ blockedVersions: ['foo-2@1.0.0'] }, '/foo-2/-/foo-2-1.0.1.tgz');

            expect(res.status).not.toHaveBeenCalled();
            expect(next).toHaveBeenCalledWith();
        });

        it('should skip an invalid blocked pattern instead of failing every request', async () => {
            const { res, next } = await get({ blockedPatterns: ['([', '^evil-'] }, '/lodash');
            expect(res.status).not.toHaveBeenCalled();
            expect(next).toHaveBeenCalledWith();

            const blocked = await get({ blockedPatterns: ['([', '^evil-'] }, '/evil-pkg/-/evil-pkg-1.0.0.tgz');
            expect(blocked.res.status).toHaveBeenCalledWith(403);
        });

        it('should hide versions outside whitelist.versions from metadata', async () => {
            const plugin = new SecurityFilterPlugin({
                mode: 'whitelist',
                whitelist: { packages: ['my-lib', 'free-lib'], patterns: [], versions: { 'my-lib': '^2.0.0' } },
            } as any, pluginOptions);
            const metadata = (name: string) => ({
                name,
                versions: Object.fromEntries(['1.0.0', '2.0.0', '2.1.0', '3.0.0'].map(v => [v, { name, version: v }])),
                'dist-tags': { latest: '3.0.0', stable: '2.1.0' },
            } as any);

            const constrained: any = await plugin.filter_metadata(metadata('my-lib'));
            const unconstrained: any = await plugin.filter_metadata(metadata('free-lib'));

            expect(Object.keys(constrained.versions)).toEqual(['2.0.0', '2.1.0']);
            expect(constrained['dist-tags']).toEqual({ stable: '2.1.0' });
            expect(Object.keys(unconstrained.versions)).toHaveLength(4);
        });

        it.each(['block', 'fallback'])('should hide versions matched by a %s rule or blockedVersions from metadata', async (strategy) => {
            const plugin = new SecurityFilterPlugin({
                mode: 'blacklist',
                blockedVersions: ['my-lib@3.0.0'],
                versionRangeRules: [{ package: 'my-lib', range: '<2.0.0', strategy }],
            } as any, pluginOptions);
            const versions = Object.fromEntries(['1.0.0', '1.5.0', '2.0.0', '3.0.0'].map(v => [v, { name: 'my-lib', version: v }]));

            const result: any = await plugin.filter_metadata({
                name: 'my-lib', versions, 'dist-tags': { latest: '3.0.0', stable: '2.0.0' },
            } as any);

            expect(Object.keys(result.versions)).toEqual(['2.0.0']);
            expect(result['dist-tags']).toEqual({ stable: '2.0.0' });
        });

        it('should report the real plugin version for a blocked package', async () => {
            const plugin = new SecurityFilterPlugin({ mode: 'blacklist', blockedPatterns: ['^evil-'] } as any, pluginOptions);

            const result: any = await plugin.filter_metadata({ name: 'evil-pkg', versions: {}, 'dist-tags': {} } as any);

            expect(result.security.plugin.version).toBe(require('../package.json').version);
        });
    });

    describe('filter_metadata - license and author checks on every version', () => {
        const metadata = (versions: Record<string, any>, latest: string): any => ({
            name: 'my-lib',
            versions: Object.fromEntries(Object.entries(versions).map(([v, extra]) => [v, { name: 'my-lib', version: v, ...extra }])),
            'dist-tags': { latest },
        });
        const licenses = { allowed: ['MIT'], blocked: [], requireLicense: true };
        const authorFilter = { enabled: true, blockedEmailDomains: ['evil.example'] };
        const evil = { author: { name: 'Mallory', email: 'mallory@evil.example' } };
        const good = { author: { name: 'Alice', email: 'alice@good.example' } };

        it('should remove only the versions with a disallowed license', async () => {
            const plugin = new SecurityFilterPlugin({ mode: 'blacklist', licenses } as any, pluginOptions);

            const result: any = await plugin.filter_metadata(metadata({
                '1.0.0': { license: 'GPL-3.0' }, '2.0.0': { license: 'MIT' }, '3.0.0': {},
            }, '2.0.0'));

            expect(Object.keys(result.versions)).toEqual(['2.0.0']);
            expect(result.security).toBeUndefined();
        });

        it('should keep older versions when only the latest has a disallowed license', async () => {
            const plugin = new SecurityFilterPlugin({ mode: 'blacklist', licenses } as any, pluginOptions);

            const result: any = await plugin.filter_metadata(metadata({
                '1.0.0': { license: 'MIT' }, '2.0.0': { license: 'GPL-3.0' },
            }, '2.0.0'));

            expect(Object.keys(result.versions)).toEqual(['1.0.0']);
            expect(result['dist-tags']).toEqual({});
        });

        it('should block the whole package when no version has an allowed license', async () => {
            const plugin = new SecurityFilterPlugin({ mode: 'blacklist', licenses } as any, pluginOptions);

            const result: any = await plugin.filter_metadata(metadata({
                '1.0.0': { license: 'GPL-3.0' }, '2.0.0': { license: 'AGPL-3.0' },
            }, '2.0.0'));

            expect(result.versions).toEqual({});
            expect(result.security).toEqual(expect.objectContaining({ blocked: true, license: 'AGPL-3.0' }));
        });

        it('should still check licenses when the latest dist-tag is missing', async () => {
            const plugin = new SecurityFilterPlugin({ mode: 'blacklist', licenses } as any, pluginOptions);
            const pkg = metadata({ '1.0.0': { license: 'GPL-3.0' }, '2.0.0': { license: 'MIT' } }, '2.0.0');
            pkg['dist-tags'] = {};

            const result: any = await plugin.filter_metadata(pkg);

            expect(Object.keys(result.versions)).toEqual(['2.0.0']);
        });

        it('should apply a blocked-only license list without requiring a license', async () => {
            const plugin = new SecurityFilterPlugin({ mode: 'blacklist', licenses: { blocked: ['GPL-3.0'] } } as any, pluginOptions);

            const result: any = await plugin.filter_metadata(metadata({
                '1.0.0': { license: 'GPL-3.0' }, '2.0.0': { license: 'MIT' }, '3.0.0': {},
            }, '3.0.0'));

            expect(Object.keys(result.versions)).toEqual(['2.0.0', '3.0.0']);
        });

        it('should apply requireLicense on its own', async () => {
            const plugin = new SecurityFilterPlugin({ mode: 'blacklist', licenses: { requireLicense: true } } as any, pluginOptions);

            const result: any = await plugin.filter_metadata(metadata({
                '1.0.0': { license: 'GPL-3.0' }, '2.0.0': {},
            }, '2.0.0'));

            expect(Object.keys(result.versions)).toEqual(['1.0.0']);
        });

        it('should still require a license by default when an allow-list is set', async () => {
            const plugin = new SecurityFilterPlugin({ mode: 'blacklist', licenses: { allowed: ['MIT'] } } as any, pluginOptions);

            const result: any = await plugin.filter_metadata(metadata({ '1.0.0': { license: 'MIT' }, '2.0.0': {} }, '2.0.0'));

            expect(Object.keys(result.versions)).toEqual(['1.0.0']);
        });

        it('should not run the license check for an empty licenses block', async () => {
            const plugin = new SecurityFilterPlugin({ mode: 'blacklist', licenses: {} } as any, pluginOptions);
            const pkg = metadata({ '1.0.0': {}, '2.0.0': { license: 'GPL-3.0' } }, '2.0.0');

            expect(await plugin.filter_metadata(pkg)).toBe(pkg);
        });

        it('should remove only the versions published by a blocked author', async () => {
            const plugin = new SecurityFilterPlugin({ mode: 'blacklist', authorFilter } as any, pluginOptions);

            const result: any = await plugin.filter_metadata(metadata({ '1.0.0': good, '2.0.0': evil, '3.0.0': good }, '3.0.0'));

            expect(Object.keys(result.versions)).toEqual(['1.0.0', '3.0.0']);
        });

        it('should block the whole package when every version has a blocked author', async () => {
            const plugin = new SecurityFilterPlugin({ mode: 'blacklist', authorFilter } as any, pluginOptions);
            const record = jest.spyOn((plugin as any).metrics, 'record');

            const result: any = await plugin.filter_metadata(metadata({ '1.0.0': evil, '2.0.0': evil }, '2.0.0'));

            expect(result.versions).toEqual({});
            expect(result.security).toEqual(expect.objectContaining({ blocked: true, blockedBy: 'domain' }));
            expect(record).toHaveBeenCalledTimes(1);
            expect(record).toHaveBeenCalledWith(expect.objectContaining({ event: 'author_blocked', version: '*' }));
        });

        it('should only warn about blocked authors in warnOnly mode', async () => {
            const plugin = new SecurityFilterPlugin({ mode: 'blacklist', authorFilter: { ...authorFilter, warnOnly: true } } as any, pluginOptions);
            const warn = jest.spyOn((plugin as any).metrics, 'recordWarning');

            const result: any = await plugin.filter_metadata(metadata({ '1.0.0': good, '2.0.0': evil }, '2.0.0'));

            expect(Object.keys(result.versions)).toEqual(['1.0.0', '2.0.0']);
            expect(warn).toHaveBeenCalledWith(expect.any(String), expect.any(String), ['2.0.0']);

            await plugin.filter_metadata(metadata({ '1.0.0': good, '2.0.0': evil }, '2.0.0'));
            plugin.destroy();
            expect(warn).toHaveBeenCalledTimes(1);
        });
    });

    describe('dry-run mode', () => {
        const rules = {
            mode: 'blacklist',
            dryRun: true,
            blockedPatterns: ['^evil-'],
            blockedVersions: ['my-lib@1.0.0'],
            metrics: { enabled: true, output: 'stdout' },
        } as any;
        const metadata = (name: string): any => ({
            name,
            versions: { '1.0.0': { name, version: '1.0.0' }, '2.0.0': { name, version: '2.0.0' } },
            'dist-tags': { latest: '2.0.0' },
        });

        beforeEach(() => {
            pluginOptions.logger.warn.mockClear();
        });

        const warnings = () => pluginOptions.logger.warn.mock.calls.map((call: any[]) => call[0]).join('\n');

        it('should return metadata untouched and log what would be removed', async () => {
            const plugin = new SecurityFilterPlugin(rules, pluginOptions);
            const pkg = metadata('my-lib');

            const result = await plugin.filter_metadata(pkg);
            plugin.destroy();

            expect(result).toBe(pkg);
            expect(warnings()).toContain('[DRY RUN]');
            expect(warnings()).toContain('my-lib: would remove 1 of 2 version(s)');
        });

        it('should not block a package that the rules reject entirely', async () => {
            const plugin = new SecurityFilterPlugin(rules, pluginOptions);
            const pkg = metadata('evil-pkg');

            const result: any = await plugin.filter_metadata(pkg);
            plugin.destroy();

            expect(result).toBe(pkg);
            expect(result.security).toBeUndefined();
            expect(warnings()).toContain('evil-pkg: would remove 2 of 2 version(s)');
        });

        it('should let blocked tarball and metadata requests through the middleware and mark the metric', async () => {
            const plugin = new SecurityFilterPlugin(rules, pluginOptions);
            const record = jest.spyOn((plugin as any).metrics.metricsBuffer, 'push');
            let middleware: any;
            plugin.register_middlewares({ use: (fn: any) => { middleware = fn; } } as any, {} as any, {} as any);

            for (const url of ['/my-lib/-/my-lib-1.0.0.tgz', '/evil-pkg']) {
                const res = { status: jest.fn().mockReturnThis(), json: jest.fn().mockReturnThis(), send: jest.fn() } as any;
                const next = jest.fn();
                await middleware({ method: 'GET', url } as any, res, next);

                expect(res.status).not.toHaveBeenCalled();
                expect(next).toHaveBeenCalledWith();
            }
            plugin.destroy();

            expect(record).toHaveBeenCalledWith(expect.objectContaining({ event: 'block', packageName: 'my-lib', version: '1.0.0', dryRun: true }));
        });

        it('should announce dry-run at start-up and stay silent about it otherwise', () => {
            new SecurityFilterPlugin(rules, pluginOptions).destroy();
            expect(warnings()).toContain('Dry-run mode is on');

            pluginOptions.logger.warn.mockClear();
            new SecurityFilterPlugin({ ...rules, dryRun: false }, pluginOptions).destroy();
            expect(warnings()).not.toContain('DRY RUN');
        });
    });

    describe('tarballs of versions removed by filter_metadata', () => {
        const licenses = { allowed: ['MIT'], blocked: [], requireLicense: true };
        const config = { mode: 'blacklist', licenses } as any;
        const packument = (name: string): any => ({
            name,
            versions: {
                '1.0.0': { name, version: '1.0.0', license: 'GPL-3.0' },
                '2.0.0': { name, version: '2.0.0', license: 'MIT' },
            },
            'dist-tags': { latest: '2.0.0' },
        });
        const request = (name: string, version: string): any => ({
            method: 'GET', url: `/${name}/-/${name}-${version}.tgz`, headers: { authorization: 'Bearer t' },
            host: 'registry.local:4873', hostname: 'registry.local', protocol: 'http', socket: { remoteAddress: '127.0.0.1' },
        });
        const response = () => ({ status: jest.fn().mockReturnThis(), json: jest.fn().mockReturnThis(), send: jest.fn() }) as any;

        /** A middleware instance and a filter instance, as Verdaccio creates them. */
        function setup(storage: any = {}, extra: Record<string, any> = {}, auth: any = {}) {
            const filter = new SecurityFilterPlugin({ ...config, ...extra }, pluginOptions);
            const mw = new SecurityFilterPlugin({ ...config, ...extra }, pluginOptions);
            let fn: any;
            mw.register_middlewares({ use: (f: any) => { fn = f; } } as any, auth, storage);
            const get = async (name: string, version: string) => {
                const res = response();
                const next = jest.fn();
                await fn(request(name, version), res, next);
                return { res, next };
            };
            const destroy = () => { filter.destroy(); mw.destroy(); };
            return { filter, mw, get, destroy };
        }

        it('should refuse the tarball of a version removed by an earlier metadata request', async () => {
            const { filter, get, destroy } = setup();
            await filter.filter_metadata(packument('removed-lib'));

            const removed = await get('removed-lib', '1.0.0');
            const kept = await get('removed-lib', '2.0.0');
            destroy();

            expect(removed.res.status).toHaveBeenCalledWith(403);
            expect(removed.res.json).toHaveBeenCalledWith(expect.objectContaining({
                error: expect.stringContaining("Version 1.0.0 was removed by the security filter: License 'GPL-3.0' is not in allowed list"),
            }));
            expect(removed.next).not.toHaveBeenCalled();
            expect(kept.next).toHaveBeenCalled();
        });

        it('should name the check that removed each version', async () => {
            const { filter, get, destroy } = setup({}, { authorFilter: { enabled: true, blockedAuthors: ['Mallory'] } });
            const pkg = packument('reasons-lib');
            for (const data of Object.values<any>(pkg.versions)) {
                data.author = { name: 'Alice' };
            }
            pkg.versions['3.0.0'] = { name: 'reasons-lib', version: '3.0.0', license: 'MIT', author: { name: 'Mallory' } };
            await filter.filter_metadata(pkg);

            const byAuthor = await get('reasons-lib', '3.0.0');
            const byLicense = await get('reasons-lib', '1.0.0');
            destroy();

            expect(byAuthor.res.json).toHaveBeenCalledWith(expect.objectContaining({ error: expect.stringContaining('Author name "Mallory" is blocked') }));
            expect(byLicense.res.json).toHaveBeenCalledWith(expect.objectContaining({ error: expect.stringContaining("License 'GPL-3.0'") }));
        });

        it('should never put the removal reasons into the served metadata', async () => {
            const { filter, destroy } = setup();

            const result = await filter.filter_metadata(packument('hidden-reasons-lib'));
            destroy();

            expect(JSON.stringify(result)).not.toContain('GPL-3.0');
            expect(Object.keys(result)).toEqual(Object.keys(packument('hidden-reasons-lib')));
        });

        it('should load the metadata through Verdaccio 7 storage once when no decision is cached', async () => {
            let filter: SecurityFilterPlugin;
            const storage = { getPackageByOptions: jest.fn(async ({ name }: any) => filter.filter_metadata(packument(name))) };
            const env = setup(storage);
            filter = env.filter;

            const first = await env.get('lockfile-lib', '1.0.0');
            const second = await env.get('lockfile-lib', '2.0.0');
            env.destroy();

            expect(first.res.status).toHaveBeenCalledWith(403);
            expect(second.next).toHaveBeenCalled();
            expect(storage.getPackageByOptions).toHaveBeenCalledTimes(1);
            expect(storage.getPackageByOptions).toHaveBeenCalledWith(expect.objectContaining({
                name: 'lockfile-lib',
                uplinksLook: true,
                requestOptions: expect.objectContaining({ host: 'registry.local:4873', headers: { authorization: 'Bearer t' } }),
            }));
        });

        it('should load the metadata through the Verdaccio 5-6 storage API', async () => {
            let filter: SecurityFilterPlugin;
            const storage = {
                getPackage: jest.fn(({ name, callback }: any) => {
                    filter.filter_metadata(packument(name)).then(result => callback(null, result), callback);
                }),
            };
            const env = setup(storage);
            filter = env.filter;

            const { res } = await env.get('legacy-lib', '1.0.0');
            env.destroy();

            expect(res.status).toHaveBeenCalledWith(403);
            expect(storage.getPackage).toHaveBeenCalledWith(expect.objectContaining({ name: 'legacy-lib', uplinksLook: true }));
        });

        it('should load only once per window when no filter is configured', async () => {
            const storage = { getPackageByOptions: jest.fn(async ({ name }: any) => packument(name)) };
            const { get, destroy } = setup(storage);

            const first = await get('middleware-only-lib', '1.0.0');
            const second = await get('middleware-only-lib', '1.0.0');
            destroy();

            expect(first.next).toHaveBeenCalled();
            expect(second.next).toHaveBeenCalled();
            expect(storage.getPackageByOptions).toHaveBeenCalledTimes(1);
        });

        it('should serve the tarball when the metadata cannot be loaded', async () => {
            const storage = { getPackageByOptions: jest.fn().mockRejectedValue(new Error('uplink down')) };
            const { get, destroy } = setup(storage);

            const { next } = await get('offline-lib', '1.0.0');
            destroy();

            expect(next).toHaveBeenCalled();
        });

        it('should refuse the tarball when the metadata cannot be loaded and onFilterError is fail-closed', async () => {
            const storage = { getPackageByOptions: jest.fn().mockRejectedValue(new Error('uplink down')) };
            const { get, destroy } = setup(storage, { errorHandling: { onFilterError: 'fail-closed' } });

            const { res, next } = await get('offline-closed-lib', '1.0.0');
            destroy();

            expect(res.status).toHaveBeenCalledWith(403);
            expect(next).not.toHaveBeenCalled();
        });

        it('should reload when the cached decision has not seen the version', async () => {
            let filter: SecurityFilterPlugin;
            const withNewVersion = (name: string) => {
                const pkg = packument(name);
                pkg.versions['3.0.0'] = { name, version: '3.0.0', license: 'GPL-3.0' };
                return pkg;
            };
            const storage = { getPackageByOptions: jest.fn(async ({ name }: any) => filter.filter_metadata(withNewVersion(name))) };
            const env = setup(storage);
            filter = env.filter;
            await filter.filter_metadata(packument('fresh-lib')); // decision made before 3.0.0 was published

            const { res } = await env.get('fresh-lib', '3.0.0');
            env.destroy();

            expect(storage.getPackageByOptions).toHaveBeenCalledTimes(1);
            expect(res.status).toHaveBeenCalledWith(403);
        });

        it('should reload for an unknown version at most once per window', async () => {
            let filter: SecurityFilterPlugin;
            const storage = { getPackageByOptions: jest.fn(async ({ name }: any) => filter.filter_metadata(packument(name))) };
            const env = setup(storage);
            filter = env.filter;
            await filter.filter_metadata(packument('unknown-version-lib'));

            const first = await env.get('unknown-version-lib', '9.9.9');
            const second = await env.get('unknown-version-lib', '9.9.9');
            env.destroy();

            expect(first.next).toHaveBeenCalled();
            expect(second.next).toHaveBeenCalled();
            expect(storage.getPackageByOptions).toHaveBeenCalledTimes(1);
        });

        it('should load the metadata once for parallel tarball requests', async () => {
            let filter: SecurityFilterPlugin;
            const storage = {
                getPackageByOptions: jest.fn(async ({ name }: any) => {
                    await new Promise(resolve => setTimeout(resolve, 20));
                    return filter.filter_metadata(packument(name));
                }),
            };
            const env = setup(storage);
            filter = env.filter;

            const results = await Promise.all([1, 2, 3, 4, 5].map(() => env.get('parallel-lib', '1.0.0')));
            env.destroy();

            expect(storage.getPackageByOptions).toHaveBeenCalledTimes(1);
            results.forEach(({ res }) => expect(res.status).toHaveBeenCalledWith(403));
        });

        it('should leave a request without access to Verdaccio, without loading anything', async () => {
            const storage = { getPackageByOptions: jest.fn() };
            const auth = { allow_access: jest.fn((_pkg: any, _user: any, cb: any) => cb(null, false)) };
            const { get, destroy } = setup(storage, {}, auth);

            const { next } = await get('private-lib', '1.0.0');
            destroy();

            expect(auth.allow_access).toHaveBeenCalledWith(expect.objectContaining({ packageName: 'private-lib' }), undefined, expect.any(Function));
            expect(storage.getPackageByOptions).not.toHaveBeenCalled();
            expect(next).toHaveBeenCalled();
        });

        it('should not reuse the reason of a package block that no longer applies', async () => {
            const { filter, get, destroy } = setup();
            const gplOnly = packument('unblocked-lib');
            delete gplOnly.versions['2.0.0'];
            await filter.filter_metadata(gplOnly); // whole package blocked
            await filter.filter_metadata(packument('unblocked-lib')); // 2.0.0 is MIT: only 1.0.0 removed

            const { res } = await get('unblocked-lib', '1.0.0');
            destroy();

            expect(res.json).toHaveBeenCalledWith(expect.objectContaining({
                error: expect.stringContaining('Version 1.0.0 was removed by the security filter'),
            }));
        });

        it('should not retry a failed load within a short window', async () => {
            const storage = { getPackageByOptions: jest.fn().mockRejectedValue(new Error('uplink down')) };
            const { get, destroy } = setup(storage);

            await get('flaky-lib', '1.0.0');
            const { next } = await get('flaky-lib', '2.0.0');
            destroy();

            expect(storage.getPackageByOptions).toHaveBeenCalledTimes(1);
            expect(next).toHaveBeenCalled();
        });

        it('should serve every tarball in dry-run mode', async () => {
            const { filter, get, destroy } = setup({}, { dryRun: true });
            await filter.filter_metadata(packument('dry-tarball-lib'));

            const { next } = await get('dry-tarball-lib', '1.0.0');
            destroy();

            expect(next).toHaveBeenCalled();
        });
    });

    describe('block reason for packages blocked in filter_metadata', () => {
        const licenses = { allowed: ['MIT'], blocked: [], requireLicense: true };
        const gplOnly = (name: string): any => ({
            name,
            versions: { '1.0.0': { name, version: '1.0.0', license: 'GPL-3.0' } },
            'dist-tags': { latest: '1.0.0' },
        });

        /** Run a metadata request; `handler` plays Verdaccio: it calls the filter, then sends the packument. */
        async function metadataRequest(config: any, name: string, handler: (filter: SecurityFilterPlugin) => Promise<any>) {
            const middlewarePlugin = new SecurityFilterPlugin(config, pluginOptions);
            const filterPlugin = new SecurityFilterPlugin(config, pluginOptions); // Verdaccio uses separate instances
            let middleware: any;
            middlewarePlugin.register_middlewares({ use: (fn: any) => { middleware = fn; } } as any, {} as any, {} as any);

            const sent: any[] = [];
            const res: any = {
                statusCode: 200,
                status: jest.fn(function (this: any, code: number) { this.statusCode = code; return this; }),
                json: jest.fn(),
                removeHeader: jest.fn(),
                send: jest.fn((body: any) => { sent.push(body); }),
            };
            let finished: Promise<void> = Promise.resolve();
            await middleware({ method: 'GET', url: `/${name}` } as any, res, () => {
                finished = handler(filterPlugin).then(packument => { res.send(JSON.stringify(packument)); });
            });
            await finished;
            return { res, body: JSON.parse(sent[0]) };
        }

        it('should turn the response into a 403 that carries the reason', async () => {
            const { res, body } = await metadataRequest({ mode: 'blacklist', licenses }, 'gpl-lib',
                filter => filter.filter_metadata(gplOnly('gpl-lib')));

            expect(res.statusCode).toBe(403);
            expect(res.removeHeader).toHaveBeenCalledWith('ETag');
            expect(body.error).toBe("Package blocked by security filter: License 'GPL-3.0' is not in allowed list");
            expect(body.security).toEqual(expect.objectContaining({ blocked: true, license: 'GPL-3.0' }));
        });

        it('should leave the response alone when the filter did not block during this request', async () => {
            // an older block of the same package must not leak into a later, allowed response
            await new SecurityFilterPlugin({ mode: 'blacklist', licenses } as any, pluginOptions).filter_metadata(gplOnly('flip-lib'));
            await new Promise(resolve => setTimeout(resolve, 5));

            const { res, body } = await metadataRequest({ mode: 'blacklist', licenses }, 'flip-lib',
                async () => ({ name: 'flip-lib', versions: { '2.0.0': {} } }));

            expect(res.statusCode).toBe(200);
            expect(Object.keys(body.versions)).toEqual(['2.0.0']);
        });

        it('should not answer 403 in dry-run mode', async () => {
            const { res, body } = await metadataRequest({ mode: 'blacklist', licenses, dryRun: true }, 'dry-lib',
                filter => filter.filter_metadata(gplOnly('dry-lib')));

            expect(res.statusCode).toBe(200);
            expect(Object.keys(body.versions)).toEqual(['1.0.0']);
        });
    });

    describe('checker logging', () => {
        it('should send checker messages to the plugin logger, not the console', async () => {
            const consoleError = jest.spyOn(console, 'error').mockImplementation(() => undefined);
            pluginOptions.logger.error.mockClear();

            const plugin = new SecurityFilterPlugin({
                mode: 'whitelist',
                whitelist: { packages: [], patterns: ['(['] },
            } as any, pluginOptions);
            await plugin.filter_metadata({ name: 'any-pkg', versions: {}, 'dist-tags': {} } as any);

            expect(consoleError).not.toHaveBeenCalled();
            expect(pluginOptions.logger.error).toHaveBeenCalledWith(expect.stringContaining('[Security Filter] [Whitelist] Invalid pattern: (['));
            consoleError.mockRestore();
        });
    });

    describe('metrics for filtered versions', () => {
        it('should record one event per filter for a metadata request, not one per version', async () => {
            const plugin = new SecurityFilterPlugin({
                mode: 'blacklist',
                metrics: { enabled: true, output: 'stdout' },
                versionRangeRules: [{ package: 'my-lib', range: '<2.0.0', strategy: 'block' }],
                licenses: { allowed: ['MIT'], blocked: [], requireLicense: true },
            } as any, pluginOptions);
            const events = jest.spyOn((plugin as any).metrics.metricsBuffer, 'push');
            const versions = Object.fromEntries(['1.0.0', '1.1.0', '2.0.0', '2.1.0', '3.0.0'].map(v =>
                [v, { name: 'my-lib', version: v, license: v.startsWith('2.') ? 'GPL-3.0' : 'MIT' }]));
            const pkg = (): any => ({ name: 'my-lib', versions: { ...versions }, 'dist-tags': { latest: '3.0.0' } });

            const result: any = await plugin.filter_metadata(pkg());
            await plugin.filter_metadata(pkg()); // the next request repeats nothing
            plugin.destroy();

            expect(Object.keys(result.versions)).toEqual(['3.0.0']);
            expect(events.mock.calls.map(call => call[0])).toEqual([
                expect.objectContaining({ event: 'block', reason: 'Version blocked by rules', metadata: { versions: ['1.0.0', '1.1.0'] } }),
                expect.objectContaining({ event: 'block', reason: 'License not allowed', metadata: { versions: ['2.0.0', '2.1.0'] } }),
            ]);
        });
    });

    describe('webhook notifications', () => {
        const webhook = { enabled: true, url: 'https://hooks.example.com/secret-token' };
        let fetchMock: jest.SpyInstance;

        const run = async (plugin: SecurityFilterPlugin, url: string) => {
            let middleware: any;
            plugin.register_middlewares({ use: (fn: any) => (middleware = fn) } as any, {} as any, {} as any);
            const res = { status: jest.fn().mockReturnThis(), json: jest.fn().mockReturnThis(), send: jest.fn() } as any;
            const next = jest.fn();
            await middleware({ method: 'GET', url }, res, next);
            return { res, next };
        };
        const sentEvents = () => fetchMock.mock.calls.flatMap(call => JSON.parse(call[1].body).events);

        beforeEach(() => {
            fetchMock = jest.spyOn(global, 'fetch').mockImplementation(async () => new Response(null, { status: 200 }));
        });

        afterEach(() => jest.restoreAllMocks());

        it('should report metadata and tarball requests refused by the middleware, without metrics enabled', async () => {
            const plugin = new SecurityFilterPlugin({
                blockedPatterns: ['^evil-'],
                blockedVersions: ['lodash@4.17.20'],
                webhook,
            } as any, pluginOptions);

            const metadata = await run(plugin, '/evil-pkg');
            await run(plugin, '/evil-pkg');                    // npm retries; one notification is enough
            const tarball = await run(plugin, '/lodash/-/lodash-4.17.20.tgz');
            await run(plugin, '/lodash/-/lodash-4.17.21.tgz'); // allowed
            await (plugin as any).webhook.flush();

            expect(metadata.res.status).toHaveBeenCalledWith(403);
            expect(tarball.res.status).toHaveBeenCalledWith(403);
            expect(fetchMock).toHaveBeenCalledTimes(1);
            expect(sentEvents()).toEqual([
                expect.objectContaining({ event: 'block', packageName: 'evil-pkg', version: '*', reason: 'Package name matches blocked pattern' }),
                expect.objectContaining({ event: 'block', packageName: 'lodash', version: '4.17.20', reason: 'Exact version match in blocklist' }),
            ]);
        });

        it('should report versions removed in filter_metadata', async () => {
            const plugin = new SecurityFilterPlugin({
                versionRangeRules: [{ package: 'my-lib', range: '<2.0.0', strategy: 'block' }],
                webhook,
            } as any, pluginOptions);

            await plugin.filter_metadata({
                name: 'my-lib',
                versions: { '1.0.0': { name: 'my-lib', version: '1.0.0' }, '2.0.0': { name: 'my-lib', version: '2.0.0' } },
                'dist-tags': { latest: '2.0.0' },
            } as any);
            await (plugin as any).webhook.flush();

            expect(sentEvents()).toEqual([
                expect.objectContaining({ packageName: 'my-lib', reason: 'Version blocked by rules', metadata: { versions: ['1.0.0'] } }),
            ]);
        });

        it('should report what dry-run would block, and block nothing', async () => {
            const plugin = new SecurityFilterPlugin({ blockedPatterns: ['^evil-'], dryRun: true, webhook } as any, pluginOptions);

            const { res, next } = await run(plugin, '/evil-pkg');
            await (plugin as any).webhook.flush();

            expect(next).toHaveBeenCalled();
            expect(res.status).not.toHaveBeenCalled();
            expect(sentEvents()).toEqual([expect.objectContaining({ packageName: 'evil-pkg', dryRun: true })]);
        });

        it('should list the webhook among the enabled features without logging its URL', () => {
            const info = pluginOptions.logger.info as jest.Mock;
            info.mockClear();
            new SecurityFilterPlugin({ webhook } as any, pluginOptions);

            const messages = info.mock.calls.flat().join('\n');
            expect(messages).toContain('features: webhook');
            expect(messages).toContain('Webhook notifications enabled: hooks.example.com (json)');
            expect(messages).not.toContain('secret-token');
        });

        it('should send nothing when no webhook is configured', async () => {
            const plugin = new SecurityFilterPlugin({ blockedPatterns: ['^evil-'] } as any, pluginOptions);

            await run(plugin, '/evil-pkg');
            await (plugin as any).webhook.flush();

            expect(fetchMock).not.toHaveBeenCalled();
        });
    });
    describe('typosquatting', () => {
        const typosquatting = { enabled: true, protectedNames: ['acme-core'] };
        const metadata = (name: string): any => ({
            name,
            versions: { '1.0.0': { name, version: '1.0.0' } },
            'dist-tags': { latest: '1.0.0' },
        });
        const middleware = (plugin: SecurityFilterPlugin) => {
            let fn: any;
            plugin.register_middlewares({ use: jest.fn(f => { fn = f; }) } as any, {} as any, {} as any);
            return fn;
        };
        const response = () => ({ status: jest.fn().mockReturnThis(), json: jest.fn().mockReturnThis(), send: jest.fn() }) as any;

        it('should block a near-miss of a popular package in filter_metadata', async () => {
            const plugin = new SecurityFilterPlugin({ mode: 'blacklist', typosquatting } as any, pluginOptions);

            const result: any = await plugin.filter_metadata(metadata('lodahs'));
            plugin.destroy();

            expect(result.versions).toEqual({});
            expect(result.security).toMatchObject({ blocked: true, reason: 'Possible typosquat of "lodash" (distance 1)' });
        });

        it('should return 403 for a tarball of a near-miss of a protected name', async () => {
            const plugin = new SecurityFilterPlugin({ mode: 'blacklist', typosquatting } as any, pluginOptions);
            const res = response();
            const next = jest.fn();

            await middleware(plugin)({ method: 'GET', url: '/acme-cor/-/acme-cor-1.0.0.tgz' } as any, res, next);
            plugin.destroy();

            expect(res.status).toHaveBeenCalledWith(403);
            expect(next).not.toHaveBeenCalled();
        });

        it('should name the typosquat target in security.rules', async () => {
            const plugin = new SecurityFilterPlugin({ mode: 'blacklist', typosquatting } as any, pluginOptions);

            const result: any = await plugin.filter_metadata(metadata('lodahs'));
            plugin.destroy();

            expect(result.security.rules).toEqual({ typosquat: { target: 'lodash', distance: 1 } });
        });

        it('should warn once per package in warnOnly mode', async () => {
            pluginOptions.logger.warn.mockClear();
            const plugin = new SecurityFilterPlugin({ mode: 'blacklist', typosquatting: { ...typosquatting, warnOnly: true } } as any, pluginOptions);
            const next = jest.fn();

            await middleware(plugin)({ method: 'GET', url: '/lodahs' } as any, response(), next);
            await plugin.filter_metadata(metadata('lodahs'));
            await middleware(plugin)({ method: 'GET', url: '/lodahs/-/lodahs-1.0.0.tgz' } as any, response(), next);
            plugin.destroy();

            const warnings = pluginOptions.logger.warn.mock.calls.flat().filter((m: any) => String(m).includes('TYPOSQUAT WARNING'));
            expect(warnings).toHaveLength(1);
        });

        it('should warn once across the middleware and the filter instance', async () => {
            const config = { mode: 'blacklist', typosquatting: { ...typosquatting, warnOnly: true } } as any;
            const filterInstance = new SecurityFilterPlugin(config, pluginOptions);
            const middlewareInstance = new SecurityFilterPlugin({ ...config }, pluginOptions);
            const filterWarn = jest.spyOn((filterInstance as any).metrics, 'recordWarning');
            const middlewareWarn = jest.spyOn((middlewareInstance as any).metrics, 'recordWarning');

            await middleware(middlewareInstance)({ method: 'GET', url: '/expres' } as any, response(), jest.fn());
            await filterInstance.filter_metadata(metadata('expres'));
            filterInstance.destroy();
            middlewareInstance.destroy();

            expect(filterWarn.mock.calls.length + middlewareWarn.mock.calls.length).toBe(1);
        });

        it('should only warn in warnOnly mode', async () => {
            pluginOptions.logger.warn.mockClear();
            const plugin = new SecurityFilterPlugin({ mode: 'blacklist', typosquatting: { ...typosquatting, warnOnly: true } } as any, pluginOptions);
            const warn = jest.spyOn((plugin as any).metrics, 'recordWarning');

            const result: any = await plugin.filter_metadata(metadata('lodahs'));
            plugin.destroy();

            expect(Object.keys(result.versions)).toEqual(['1.0.0']);
            expect(warn).toHaveBeenCalledWith('lodahs', expect.stringContaining('Possible typosquat of "lodash"'));
            expect(pluginOptions.logger.warn.mock.calls.flat().join('\n')).toContain('Possible typosquat of "lodash"');
        });

        it('should serve the package untouched in dry-run mode', async () => {
            const plugin = new SecurityFilterPlugin({ mode: 'blacklist', dryRun: true, typosquatting } as any, pluginOptions);
            const pkg = metadata('lodahs');

            const result = await plugin.filter_metadata(pkg);
            plugin.destroy();

            expect(result).toBe(pkg);
        });

        it('should not flag a package the whitelist allows', async () => {
            const plugin = new SecurityFilterPlugin({
                mode: 'whitelist', whitelist: { packages: ['acme-cor'], patterns: [] }, typosquatting,
            } as any, pluginOptions);

            const result: any = await plugin.filter_metadata(metadata('acme-cor'));
            plugin.destroy();

            expect(Object.keys(result.versions)).toEqual(['1.0.0']);
        });

        it('should allow established packages', async () => {
            const plugin = new SecurityFilterPlugin({ mode: 'blacklist', typosquatting } as any, pluginOptions);

            const result: any = await plugin.filter_metadata(metadata('preact'));
            plugin.destroy();

            expect(Object.keys(result.versions)).toEqual(['1.0.0']);
        });
    });
    describe('registry signatures', () => {
        const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
        const keys = [{ keyid: 'SHA256:test', key: pair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'), expires: null }];
        const signed = (name: string, version: string, tampered = false): any => {
            const integrity = `sha512-${version}==`;
            const sig = crypto.sign('sha256', Buffer.from(`${name}@${version}:${integrity}`), pair.privateKey).toString('base64');
            return { name, version, dist: { integrity: tampered ? 'sha512-evil==' : integrity, signatures: [{ keyid: 'SHA256:test', sig }] } };
        };
        const unsigned = (name: string, version: string): any => ({ name, version, dist: { integrity: `sha512-${version}==` } });
        const metadata = (versions: any[]): any => ({
            name: versions[0].name,
            versions: Object.fromEntries(versions.map(v => [v.version, v])),
            'dist-tags': { latest: versions[versions.length - 1].version },
        });
        const plugin = (signatures: Record<string, any> = {}, extra: Record<string, any> = {}) =>
            new SecurityFilterPlugin({ mode: 'blacklist', signatures: { enabled: true, keys, ...signatures }, ...extra } as any, pluginOptions);

        it('should remove a version with an invalid signature', async () => {
            const p = plugin();
            const filtered = jest.spyOn((p as any).metrics, 'recordFiltered');

            const result: any = await p.filter_metadata(metadata([signed('sig-lib', '1.0.0'), signed('sig-lib', '2.0.0', true)]));
            p.destroy();

            expect(Object.keys(result.versions)).toEqual(['1.0.0']);
            expect(filtered).toHaveBeenCalledWith('sig-lib', ['2.0.0'], 'Invalid registry signature');
        });

        it('should block the package when every signature is invalid', async () => {
            const p = plugin();

            const result: any = await p.filter_metadata(metadata([signed('sig-bad', '1.0.0', true)]));
            p.destroy();

            expect(result.security).toMatchObject({ blocked: true, reason: 'Invalid registry signature' });
        });

        it('should keep unsigned versions by default and warn once per package', async () => {
            pluginOptions.logger.warn.mockClear();
            const p = plugin();
            const warn = jest.spyOn((p as any).metrics, 'recordWarning');
            const pkg = () => metadata([unsigned('internal-lib', '1.0.0'), unsigned('internal-lib', '2.0.0')]);

            const first: any = await p.filter_metadata(pkg());
            await p.filter_metadata(pkg());
            p.destroy();

            expect(Object.keys(first.versions)).toEqual(['1.0.0', '2.0.0']);
            const warnings = pluginOptions.logger.warn.mock.calls.flat().filter((m: any) => String(m).includes('unsigned'));
            expect(warnings).toHaveLength(1);
            expect(warnings[0]).toContain('internal-lib: 2 unsigned version(s)');
            expect(warn).toHaveBeenCalledWith('internal-lib', 'Missing registry signature', ['1.0.0', '2.0.0']);
        });

        it('should remove unsigned versions with onMissing block', async () => {
            const p = plugin({ onMissing: 'block' });

            const result: any = await p.filter_metadata(metadata([unsigned('mixed-lib', '1.0.0'), signed('mixed-lib', '2.0.0')]));
            p.destroy();

            expect(Object.keys(result.versions)).toEqual(['2.0.0']);
        });

        it('should reject a signed manifest moved under another version key', async () => {
            const p = plugin({ onMissing: 'block' });
            const pkg = metadata([signed('moved-lib', '1.0.0'), signed('moved-lib', '2.0.0')]);
            pkg.versions['2.0.0'] = { ...pkg.versions['1.0.0'] };

            const result: any = await p.filter_metadata(pkg);
            p.destroy();

            expect(Object.keys(result.versions)).toEqual(['1.0.0']);
        });

        it('should check each version once per request', async () => {
            const p = plugin();
            const check = jest.spyOn((p as any).signatureChecker, 'check');

            await p.filter_metadata(metadata([signed('once-lib', '1.0.0'), signed('once-lib', '2.0.0'), unsigned('once-lib', '3.0.0')]));
            p.destroy();

            expect(check).toHaveBeenCalledTimes(3);
        });

        it('should serve the package untouched in dry-run mode', async () => {
            const p = plugin({}, { dryRun: true });
            const pkg = metadata([signed('dry-sig', '1.0.0', true)]);

            const result = await p.filter_metadata(pkg);
            p.destroy();

            expect(result).toBe(pkg);
        });
    });

    describe('provenance attestations', () => {
        /** [version, has provenance, publish date] */
        const metadata = (name: string, versions: [string, boolean, string][]): any => ({
            name,
            versions: Object.fromEntries(versions.map(([version, attested]) => [version, {
                name,
                version,
                dist: attested
                    ? { integrity: `sha512-${version}`, attestations: { url: 'https://example.test', provenance: { predicateType: 'https://slsa.dev/provenance/v1' } } }
                    : { integrity: `sha512-${version}` },
            }])),
            time: Object.fromEntries(versions.map(([version, , date]) => [version, `${date}T00:00:00.000Z`])),
            'dist-tags': { latest: versions[versions.length - 1][0] },
        });
        const downgraded = (name: string) => metadata(name, [['1.0.0', true, '2024-01-01'], ['2.0.0', false, '2024-06-01']]);
        const unattested = (name: string) => metadata(name, [['1.0.0', false, '2024-01-01'], ['2.0.0', false, '2024-06-01']]);
        const plugin = (provenance: Record<string, any> = {}, extra: Record<string, any> = {}) =>
            new SecurityFilterPlugin({ mode: 'blacklist', provenance: { enabled: true, ...provenance }, ...extra } as any, pluginOptions);

        it('should remove a version that lost provenance', async () => {
            const p = plugin();
            const filtered = jest.spyOn((p as any).metrics, 'recordFiltered');

            const result: any = await p.filter_metadata(downgraded('prov-lib'));
            p.destroy();

            expect(Object.keys(result.versions)).toEqual(['1.0.0']);
            expect(filtered).toHaveBeenCalledWith('prov-lib', ['2.0.0'], 'Provenance downgrade');
        });

        it('should block the package when every version is rejected', async () => {
            const p = plugin({ onMissing: 'block' });
            const blocked = jest.spyOn((p as any).metrics, 'recordBlock');

            const result: any = await p.filter_metadata(unattested('prov-none'));
            p.destroy();

            expect(result.security).toMatchObject({ blocked: true, reason: 'Missing provenance' });
            expect(blocked).toHaveBeenCalledWith('prov-none', '*', 'Missing provenance');
        });

        it('should keep packages without provenance by default', async () => {
            const p = plugin();

            const result: any = await p.filter_metadata(unattested('prov-plain'));
            p.destroy();

            expect(Object.keys(result.versions)).toEqual(['1.0.0', '2.0.0']);
        });

        it('should warn once per package with onMissing warn', async () => {
            pluginOptions.logger.warn.mockClear();
            const p = plugin({ onMissing: 'warn' });
            const warn = jest.spyOn((p as any).metrics, 'recordWarning');

            const first: any = await p.filter_metadata(unattested('prov-warn'));
            await p.filter_metadata(unattested('prov-warn'));
            p.destroy();

            expect(Object.keys(first.versions)).toEqual(['1.0.0', '2.0.0']);
            const warnings = pluginOptions.logger.warn.mock.calls.flat().filter((m: any) => String(m).includes('PROVENANCE WARNING'));
            expect(warnings).toHaveLength(1);
            expect(warnings[0]).toContain('prov-warn: 2 version(s) - Missing provenance');
            expect(warn).toHaveBeenCalledWith('prov-warn', 'Missing provenance', ['1.0.0', '2.0.0']);
        });

        it('should keep a whitelisted package', async () => {
            const p = plugin({}, { whitelist: { packages: ['prov-trusted'], patterns: [] } });

            const result: any = await p.filter_metadata(downgraded('prov-trusted'));
            p.destroy();

            expect(Object.keys(result.versions)).toEqual(['1.0.0', '2.0.0']);
        });

        it('should keep a package matched by a whitelist pattern', async () => {
            const p = plugin({}, { whitelist: { packages: [], patterns: ['^prov-pattern-'] } });

            const result: any = await p.filter_metadata(downgraded('prov-pattern-lib'));
            p.destroy();

            expect(Object.keys(result.versions)).toEqual(['1.0.0', '2.0.0']);
        });

        it('should find a downgrade after an earlier step removed the first attested version', async () => {
            const p = plugin({}, { blockedVersions: ['prov-cut@1.0.0'] });
            const pkg = metadata('prov-cut', [['1.0.0', true, '2024-01-01'], ['1.1.0', false, '2024-02-01'], ['1.2.0', true, '2024-03-01']]);

            const result: any = await p.filter_metadata(pkg);
            p.destroy();

            expect(Object.keys(result.versions)).toEqual(['1.2.0']);
        });

        it('should still check whitelisted packages in whitelist mode', async () => {
            const p = plugin({}, { mode: 'whitelist', whitelist: { packages: ['prov-allowed'], patterns: [] } });

            const result: any = await p.filter_metadata(downgraded('prov-allowed'));
            p.destroy();

            expect(Object.keys(result.versions)).toEqual(['1.0.0']);
        });

        it('should serve the package untouched in dry-run mode', async () => {
            const p = plugin({}, { dryRun: true });
            const pkg = downgraded('prov-dry');

            const result = await p.filter_metadata(pkg);
            p.destroy();

            expect(result).toBe(pkg);
        });
    });
});
