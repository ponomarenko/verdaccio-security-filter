/**
 * End-to-end tests: a real Verdaccio, started in a child process, loads the BUILT plugin
 * (run `npm run build` first; `npm run test:e2e` does it) and proxies a mock uplink.
 * Verdaccio 7 loads ESM-only packages that Jest cannot require, hence the separate process. It is started
 * through runServer, not the CLI, because the CLI refuses Node < 24 and CI runs Node 22.
 * OSV is stubbed: osv-stub.js, preloaded into Verdaccio, sends its calls to a local server in this process,
 * so no test touches the network; the webhook receiver is local.
 */
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as http from 'http';
import * as os from 'os';
import * as path from 'path';
import { ChildProcess, execFile, spawn } from 'child_process';
import { AddressInfo } from 'net';

const REPO_ROOT = path.resolve(__dirname, '..', '..');
/** E2E_VERDACCIO points at another Verdaccio install (CI runs the suite on Verdaccio 6 that way); default: the dev dependency. */
const START_VERDACCIO = "require(process.env.E2E_VERDACCIO || 'verdaccio').runServer(process.argv[1]).then(app => app.listen(Number(process.argv[2]), '127.0.0.1'))";
const VERSIONS = ['1.0.0', '1.5.0', '2.0.0'];
const PUBLISHED = { '1.0.0': '2020-01-01T00:00:00.000Z', '1.5.0': '2021-01-01T00:00:00.000Z', '2.0.0': '2022-01-01T00:00:00.000Z' };

/** The uplink signs every version like npm; 1.5.0's integrity is altered after signing. */
const SIGNING = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const SIGNING_KEY = { keyid: 'SHA256:e2e', key: SIGNING.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'), expires: null };
function signedDist(name: string, version: string) {
    const integrity = `sha512-${Buffer.from(version).toString('base64')}`;
    const sig = crypto.sign('sha256', Buffer.from(`${name}@${version}:${integrity}`), SIGNING.privateKey).toString('base64');
    return { integrity: version === '1.5.0' ? 'sha512-dGFtcGVyZWQ=' : integrity, signatures: [{ keyid: SIGNING_KEY.keyid, sig }] };
}

/** What the stubbed OSV answers; replaced per test. A thrown error drops the connection. */
let osvHandler: () => Promise<Response> = async () => Response.json({ vulns: [] });
let osvCalls = 0;
let osvStubPort: number;

function listen(server: http.Server): Promise<number> {
    return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve((server.address() as AddressInfo).port)));
}

function close(server: http.Server): Promise<void> {
    return new Promise(resolve => server.close(() => resolve()));
}

/** A registry that knows every package name and serves the same three versions for each. */
function createUplink(): http.Server {
    const server = http.createServer((req, res) => {
        const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
        const url = decodeURIComponent(req.url || '');

        if (url.endsWith('.tgz')) {
            res.setHeader('content-type', 'application/octet-stream');
            res.end('fake tarball');
            return;
        }

        const name = url.slice(1);
        const file = name.split('/').pop();
        const versions = Object.fromEntries(VERSIONS.map(version => [version, {
            name,
            version,
            license: version === '1.0.0' ? 'GPL-3.0' : 'MIT',
            dist: {
                tarball: `${base}/${name}/-/${file}-${version}.tgz`,
                shasum: 'da39a3ee5e6b4b0d3255bfef95601890afd80709',
                ...signedDist(name, version),
                // 1.0.0 predates provenance, 1.5.0 was published with it, 2.0.0 lost it.
                ...(version !== '1.5.0' ? {} : {
                    attestations: { url: `${base}/-/npm/v1/attestations/${name}@${version}`, provenance: { predicateType: 'https://slsa.dev/provenance/v1' } },
                }),
            },
        }]));
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ name, 'dist-tags': { latest: '2.0.0' }, versions, time: PUBLISHED }));
    });
    return server;
}

/** Stands in for api.osv.dev; Verdaccio's OSV calls arrive here through osv-stub.js. */
function createOsvStub(): http.Server {
    return http.createServer(async (req, res) => {
        osvCalls++;
        try {
            const response = await osvHandler();
            res.writeHead(response.status, { 'content-type': 'application/json' });
            res.end(await response.text());
        } catch {
            res.destroy();
        }
    });
}

/** A port that was free a moment ago, for Verdaccio's --listen. */
async function freePort(): Promise<number> {
    const server = http.createServer();
    const port = await listen(server);
    await close(server);
    return port;
}

async function waitForPing(url: string, child: ChildProcess, output: () => string): Promise<void> {
    const deadline = Date.now() + 30000;
    while (Date.now() < deadline) {
        if (child.exitCode !== null) throw new Error(`Verdaccio exited with ${child.exitCode}:\n${output()}`);
        try {
            if ((await fetch(`${url}/-/ping`)).ok) return;
        } catch {
            // not listening yet
        }
        await new Promise(resolve => setTimeout(resolve, 100));
    }
    child.kill('SIGKILL');
    throw new Error(`Verdaccio did not start within 30s:\n${output()}`);
}

interface Registry {
    get(urlPath: string): Promise<{ status: number; body: any }>;
    request(method: string, urlPath: string, body?: unknown): Promise<{ status: number; body: any }>;
    stop(): Promise<void>;
    /** Everything Verdaccio has logged so far. */
    output(): string;
    url: string;
}

async function startRegistry(pluginConfig: Record<string, unknown>, { middlewareOnly = false } = {}): Promise<Registry> {
    const uplink = createUplink();
    const uplinkPort = await listen(uplink);

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vsf-e2e-'));
    fs.mkdirSync(path.join(dir, 'plugins'));
    // Verdaccio resolves "<plugins>/verdaccio-<name>"; point it at this checkout (package.json "main" is the build).
    fs.symlinkSync(REPO_ROOT, path.join(dir, 'plugins', 'verdaccio-security-filter'), 'dir');

    const config = { ...pluginConfig, cveCheck: pluginConfig.cveCheck && { cacheDir: path.join(dir, 'cve-cache'), ...(pluginConfig.cveCheck as object) } };
    // JSON is valid YAML.
    fs.writeFileSync(path.join(dir, 'config.yaml'), JSON.stringify({
        storage: path.join(dir, 'storage'),
        plugins: path.join(dir, 'plugins'),
        auth: { htpasswd: { file: path.join(dir, 'htpasswd') } },
        uplinks: { mock: { url: `http://127.0.0.1:${uplinkPort}` } },
        packages: {
            '@*/*': { access: '$all', publish: '$authenticated', proxy: 'mock' },
            '**': { access: '$all', publish: '$authenticated', proxy: 'mock' },
        },
        // Both layers, as the README tells users to configure it.
        ...(middlewareOnly ? {} : { filters: { 'security-filter': config } }),
        middlewares: { 'security-filter': config },
        log: { type: 'stdout', format: 'json', level: 'warn' },
    }));

    const port = await freePort();
    const url = `http://127.0.0.1:${port}`;
    let output = '';
    const child = spawn(process.execPath, [
        '--require', path.join(__dirname, 'osv-stub.js'), '-e', START_VERDACCIO, path.join(dir, 'config.yaml'), String(port),
    ], {
        cwd: REPO_ROOT,
        env: { ...process.env, OSV_STUB_URL: `http://127.0.0.1:${osvStubPort}/` },
        stdio: ['ignore', 'pipe', 'pipe'],
    });
    child.stdout!.on('data', chunk => (output += chunk));
    child.stderr!.on('data', chunk => (output += chunk));
    const exited = new Promise<void>(resolve => child.once('exit', () => resolve()));

    try {
        await waitForPing(url, child, () => output);
    } catch (error) {
        await close(uplink);
        fs.rmSync(dir, { recursive: true, force: true });
        throw error;
    }

    const request = async (method: string, urlPath: string, body?: unknown) => {
        const response = await fetch(`${url}${urlPath}`, {
            method,
            headers: body ? { 'content-type': 'application/json' } : undefined,
            body: body ? JSON.stringify(body) : undefined,
        });
        const text = await response.text();
        try {
            return { status: response.status, body: JSON.parse(text) };
        } catch {
            return { status: response.status, body: text };
        }
    };

    return {
        url,
        output: () => output,
        request,
        get: urlPath => request('GET', urlPath),
        async stop() {
            child.kill();
            await Promise.all([exited, close(uplink)]);
            fs.rmSync(dir, { recursive: true, force: true });
        },
    };
}

const versionsOf = (response: { body: any }) => Object.keys(response.body.versions || {});

describe('plugin inside a running Verdaccio', () => {
    let registry: Registry;
    let osvStub: http.Server;

    beforeAll(async () => {
        osvStub = createOsvStub();
        osvStubPort = await listen(osvStub);
    });

    afterAll(async () => {
        osvStub.closeAllConnections();
        await close(osvStub);
    });

    beforeEach(() => {
        osvCalls = 0;
        osvHandler = async () => Response.json({ vulns: [] });
    });

    afterEach(async () => {
        await registry?.stop();
    });

    describe('blacklist rules', () => {
        beforeEach(async () => {
            registry = await startRegistry({
                mode: 'blacklist',
                blockedVersions: ['demo-pkg@1.5.0'],
                versionRangeRules: [{ package: 'demo-pkg', range: '<1.5.0', strategy: 'block' }],
                blockedPatterns: ['^evil-'],
                blockedScopes: ['@bad'],
            });
        });

        it('serves an unrestricted package untouched', async () => {
            const metadata = await registry.get('/other-pkg');

            expect(metadata.status).toBe(200);
            expect(versionsOf(metadata)).toEqual(VERSIONS);
            expect(metadata.body['dist-tags']).toEqual({ latest: '2.0.0' });
        });

        it('hides versions blocked by blockedVersions and versionRangeRules, and refuses their tarballs', async () => {
            const metadata = await registry.get('/demo-pkg');
            expect(versionsOf(metadata)).toEqual(['2.0.0']);

            for (const version of ['1.0.0', '1.5.0']) {
                const tarball = await registry.get(`/demo-pkg/-/demo-pkg-${version}.tgz`);
                expect(tarball.status).toBe(403);
                expect(tarball.body).toEqual(expect.objectContaining({ error: expect.stringContaining('Package blocked by security filter: '), version }));
            }

            const allowed = await registry.get('/demo-pkg/-/demo-pkg-2.0.0.tgz');
            expect(allowed.status).toBe(200);
            expect(allowed.body).toBe('fake tarball');
        });

        it('blocks a package by name pattern', async () => {
            const metadata = await registry.get('/evil-pkg');
            expect(metadata.status).toBe(403);
            expect(metadata.body.error).toContain('Package blocked by security filter: ');
            expect(metadata.body.security).toEqual(expect.objectContaining({ blocked: true }));

            expect((await registry.get('/evil-pkg/-/evil-pkg-1.0.0.tgz')).status).toBe(403);
        });

        it.each(['/@bad/pkg', '/@bad%2fpkg'])('blocks a scoped package requested as %s', async (urlPath) => {
            const metadata = await registry.get(urlPath);
            expect(metadata.status).toBe(403);
            expect(metadata.body.error).toContain('Package blocked by security filter: ');
            expect(metadata.body.security).toEqual(expect.objectContaining({ blocked: true }));

            expect((await registry.get('/@bad/pkg/-/pkg-1.0.0.tgz')).status).toBe(403);
        });
    });

    describe('whitelist mode', () => {
        beforeEach(async () => {
            registry = await startRegistry({ mode: 'whitelist', whitelist: { packages: ['demo-pkg'], patterns: [] } });
        });

        it('serves whitelisted packages and blocks everything else', async () => {
            expect(versionsOf(await registry.get('/demo-pkg'))).toEqual(VERSIONS);
            expect((await registry.get('/demo-pkg/-/demo-pkg-1.0.0.tgz')).status).toBe(200);

            const blocked = await registry.get('/other-pkg');
            expect(blocked.status).toBe(403);
            expect(blocked.body.error).toContain('Package blocked by security filter: ');
            expect(blocked.body.security).toEqual(expect.objectContaining({ blocked: true }));
            expect((await registry.get('/other-pkg/-/other-pkg-1.0.0.tgz')).status).toBe(403);
        });

        it('leaves Verdaccio API routes and publish requests to Verdaccio', async () => {
            expect((await registry.get('/-/ping')).status).toBe(200);

            // Anonymous publish of a non-whitelisted name: Verdaccio must be the one refusing it.
            const publish = await registry.request('PUT', '/other-pkg', { name: 'other-pkg', versions: {}, _attachments: {} });
            expect([401, 403]).toContain(publish.status);
            expect(JSON.stringify(publish.body)).not.toContain('security filter');
        });
    });

    describe('whitelist version constraints', () => {
        it('lists only versions inside whitelist.versions and refuses the other tarballs', async () => {
            registry = await startRegistry({
                mode: 'whitelist',
                whitelist: { packages: ['demo-pkg'], patterns: [], versions: { 'demo-pkg': '^1.0.0' } },
            });

            const metadata = await registry.get('/demo-pkg');
            expect(versionsOf(metadata)).toEqual(['1.0.0', '1.5.0']);
            // The plugin drops the dist-tag of a removed version; Verdaccio then points `latest`
            // at the highest version that is left.
            expect(metadata.body['dist-tags']).toEqual({ latest: '1.5.0' });

            expect((await registry.get('/demo-pkg/-/demo-pkg-1.5.0.tgz')).status).toBe(200);
            expect((await registry.get('/demo-pkg/-/demo-pkg-2.0.0.tgz')).status).toBe(403);
        });
    });

    describe('license check', () => {
        it('removes only the versions with a disallowed license', async () => {
            registry = await startRegistry({ mode: 'blacklist', licenses: { allowed: ['MIT'], blocked: [], requireLicense: true } });

            const metadata = await registry.get('/demo-pkg');

            expect(versionsOf(metadata)).toEqual(['1.5.0', '2.0.0']);
            expect(metadata.body['dist-tags']).toEqual({ latest: '2.0.0' });
        });
    });

    describe('registry signatures', () => {
        it('keeps the uplink signatures through Verdaccio and removes the tampered version', async () => {
            registry = await startRegistry({ mode: 'blacklist', signatures: { enabled: true, keys: [SIGNING_KEY] } });

            const metadata = await registry.get('/demo-pkg');

            expect(versionsOf(metadata)).toEqual(['1.0.0', '2.0.0']);
        });
    });

    describe('provenance attestations', () => {
        it('keeps the uplink attestations through Verdaccio and removes the version without provenance', async () => {
            // 1.0.0 is kept because it was published before 1.5.0, the first attested version; 2.0.0 is a downgrade.
            // If Verdaccio dropped dist.attestations nothing would be removed; if it dropped time, 1.0.0 would go too.
            registry = await startRegistry({ mode: 'blacklist', provenance: { enabled: true } });

            expect(versionsOf(await registry.get('/demo-pkg'))).toEqual(['1.0.0', '1.5.0']);
        });
    });

    describe('blocked-only license list', () => {
        it('removes the versions with a blocked license', async () => {
            registry = await startRegistry({ mode: 'blacklist', licenses: { blocked: ['GPL-3.0'] } });

            expect(versionsOf(await registry.get('/demo-pkg'))).toEqual(['1.5.0', '2.0.0']);
        });

        it('refuses the tarball of a removed version requested without metadata, as npm ci does', async () => {
            registry = await startRegistry({ mode: 'blacklist', licenses: { blocked: ['GPL-3.0'] } });

            const removed = await registry.get('/demo-pkg/-/demo-pkg-1.0.0.tgz');
            expect(removed.status).toBe(403);
            expect(removed.body.error).toContain('Version 1.0.0 was removed by the security filter');
            expect((await registry.get('/demo-pkg/-/demo-pkg-2.0.0.tgz')).status).toBe(200);
        });
    });

    describe('checks without a filters block', () => {
        const licenses = { blocked: ['GPL-3.0'] };

        it('warns at start-up that they are not active', async () => {
            registry = await startRegistry({ licenses }, { middlewareOnly: true });
            expect(registry.output()).toContain('NOT ACTIVE: licenses.');
            expect(versionsOf(await registry.get('/demo-pkg'))).toEqual(VERSIONS);
        });

        it('does not warn when both blocks are configured', async () => {
            registry = await startRegistry({ licenses });
            await registry.get('/demo-pkg');
            expect(registry.output()).toContain('LICENSE FILTERED');
            expect(registry.output()).not.toContain('NOT ACTIVE');
        });
    });

    describe('dry-run mode', () => {
        it('serves everything the rules would block', async () => {
            registry = await startRegistry({
                mode: 'blacklist',
                dryRun: true,
                blockedVersions: ['demo-pkg@1.5.0'],
                blockedPatterns: ['^evil-'],
                licenses: { allowed: ['MIT'], blocked: [], requireLicense: true },
            });

            expect(versionsOf(await registry.get('/demo-pkg'))).toEqual(VERSIONS);
            expect((await registry.get('/demo-pkg/-/demo-pkg-1.5.0.tgz')).status).toBe(200);

            const evil = await registry.get('/evil-pkg');
            expect(versionsOf(evil)).toEqual(VERSIONS);
            expect(evil.body.security).toBeUndefined();
            expect((await registry.get('/evil-pkg/-/evil-pkg-1.0.0.tgz')).status).toBe(200);
        });
    });

    describe('webhook notifications', () => {
        it('posts signed blocks and warnings decided by the middleware and by filter_metadata', async () => {
            const events: any[] = [];
            let onEvent = () => undefined as void;
            const receiver = http.createServer((req, res) => {
                let data = '';
                req.on('data', chunk => (data += chunk));
                req.on('end', () => {
                    expect(req.headers['x-token']).toBe('e2e');
                    const timestamp = String(req.headers['x-webhook-timestamp']);
                    const expected = crypto.createHmac('sha256', 'e2e-secret').update(`${timestamp}.${data}`).digest('hex');
                    expect(req.headers['x-webhook-signature']).toBe(`sha256=${expected}`);
                    events.push(...JSON.parse(data).events);
                    res.end();
                    onEvent();
                });
            });
            const receiverPort = await listen(receiver);

            try {
                registry = await startRegistry({
                    mode: 'blacklist',
                    blockedPatterns: ['^evil-'],
                    licenses: { blocked: ['GPL-3.0'] },
                    provenance: { enabled: true, onDowngrade: 'warn' },
                    webhook: {
                        enabled: true,
                        url: `http://127.0.0.1:${receiverPort}/hook`,
                        headers: { 'X-Token': 'e2e' },
                        secret: 'e2e-secret',
                        events: ['block', 'warn'],
                    },
                });

                expect((await registry.get('/evil-pkg')).status).toBe(403);
                expect((await registry.get('/evil-pkg')).status).toBe(403);
                expect(versionsOf(await registry.get('/demo-pkg'))).toEqual(['1.5.0', '2.0.0']);

                // The two layers are separate plugin instances, each sends its own batch after a few seconds.
                await new Promise<void>((resolve, reject) => {
                    const timeout = setTimeout(() => reject(new Error(`got ${events.length} of 3 events`)), 15000);
                    onEvent = () => {
                        if (events.length >= 3) {
                            clearTimeout(timeout);
                            resolve();
                        }
                    };
                    onEvent();
                });

                expect(events).toHaveLength(3);
                expect(events).toEqual(expect.arrayContaining([
                    expect.objectContaining({ event: 'warn', packageName: 'demo-pkg', reason: 'Provenance downgrade', metadata: { versions: ['2.0.0'] } }),
                    expect.objectContaining({ event: 'block', packageName: 'evil-pkg', version: '*', reason: 'Package name matches blocked pattern' }),
                    expect.objectContaining({ event: 'block', packageName: 'demo-pkg', reason: 'License not allowed', metadata: { versions: ['1.0.0'] } }),
                ]));
            } finally {
                await close(receiver);
            }
        }, 30000);
    });

    describe('CVE check', () => {
        const fixedIn2 = {
            id: 'GHSA-e2e',
            database_specific: { severity: 'HIGH' },
            affected: [{ package: { name: 'demo-pkg' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.0.0' }] }] }],
        };
        const cveCheck = { enabled: true, autoBlock: true, severity: ['high', 'critical'] };

        it('removes only the vulnerable versions and asks OSV once per package', async () => {
            osvHandler = async () => Response.json({ vulns: [fixedIn2] });
            registry = await startRegistry({ mode: 'blacklist', cveCheck });

            expect(versionsOf(await registry.get('/demo-pkg'))).toEqual(['2.0.0']);
            expect(versionsOf(await registry.get('/demo-pkg'))).toEqual(['2.0.0']);
            expect(osvCalls).toBe(1);
        });

        it('lets Verdaccio re-point latest when the latest version is the vulnerable one', async () => {
            osvHandler = async () => Response.json({ vulns: [{
                id: 'GHSA-e2e-latest',
                database_specific: { severity: 'HIGH' },
                affected: [{ ranges: [{ type: 'SEMVER', events: [{ introduced: '2.0.0' }] }] }],
            }] });
            registry = await startRegistry({ mode: 'blacklist', cveCheck });

            const metadata = await registry.get('/demo-pkg');

            // The plugin drops the dist-tag; Verdaccio points latest at the highest version left.
            expect(versionsOf(metadata)).toEqual(['1.0.0', '1.5.0']);
            expect(metadata.body['dist-tags']).toEqual({ latest: '1.5.0' });
        });

        it('serves the package unchecked when OSV is down and onCveCheckError is fail-open', async () => {
            osvHandler = async () => { throw new Error('OSV down'); };
            registry = await startRegistry({ mode: 'blacklist', cveCheck, errorHandling: { onCveCheckError: 'fail-open' } });

            expect(versionsOf(await registry.get('/demo-pkg'))).toEqual(VERSIONS);
        });

        it('blocks the package when OSV is down and onCveCheckError is fail-closed', async () => {
            osvHandler = async () => { throw new Error('OSV down'); };
            registry = await startRegistry({ mode: 'blacklist', cveCheck, errorHandling: { onCveCheckError: 'fail-closed' } });

            // Decided inside filter_metadata; the middleware turns Verdaccio's empty packument into a 403.
            const metadata = await registry.get('/demo-pkg');
            expect(metadata.status).toBe(403);
            expect(metadata.body.error).toContain('Package blocked by security filter: CVE check failed');
            expect(metadata.body.security).toEqual(expect.objectContaining({ blocked: true }));
        });
    });

    describe('block reason', () => {
        it('answers 403 with the reason when the license check rejects every version', async () => {
            registry = await startRegistry({ mode: 'blacklist', licenses: { allowed: ['Apache-2.0'], blocked: [], requireLicense: true } });

            const metadata = await registry.get('/demo-pkg');

            expect(metadata.status).toBe(403);
            expect(metadata.body.error).toBe("Package blocked by security filter: License 'MIT' is not in allowed list");
        });

        it('is what the npm CLI prints', async () => {
            registry = await startRegistry({ mode: 'blacklist', licenses: { allowed: ['Apache-2.0'], blocked: [], requireLicense: true } });
            const project = fs.mkdtempSync(path.join(os.tmpdir(), 'vsf-e2e-npm-'));
            fs.writeFileSync(path.join(project, 'package.json'), '{"name":"e2e-project","version":"1.0.0"}');

            // Not the sync variant: this process is also the registry npm talks to.
            const output = await new Promise<string>(resolve => execFile('npm', [
                'install', 'demo-pkg', '--registry', registry.url, '--cache', path.join(project, '.cache'),
                '--no-audit', '--no-fund', '--fetch-retries=0',
            ], { cwd: project, encoding: 'utf8' }, (_error, stdout, stderr) => resolve(stdout + stderr)));
            fs.rmSync(project, { recursive: true, force: true });

            expect(output).toContain('E403');
            expect(output).toContain("Package blocked by security filter: License 'MIT' is not in allowed list");
        }, 60000);
    });
});
