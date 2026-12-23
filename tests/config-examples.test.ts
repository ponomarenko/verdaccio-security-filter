import * as fs from 'fs';
import * as path from 'path';
import SecurityFilterPlugin from '../src/index';

// eslint-disable-next-line @typescript-eslint/no-require-imports
const yaml = require('js-yaml');
const ROOT = path.join(__dirname, '..');

/** Registers the middleware the way Verdaccio does and returns the start-up warnings. */
function startupWarnings(verdaccioConfig: any): string[] {
    const logger: any = { error: jest.fn(), info: jest.fn(), debug: jest.fn(), trace: jest.fn(), warn: jest.fn() };
    const plugin = new SecurityFilterPlugin(verdaccioConfig.middlewares['security-filter'], { config: verdaccioConfig, logger } as any);
    plugin.register_middlewares({ use: jest.fn() } as any, {} as any, {} as any);
    plugin.destroy();
    return logger.warn.mock.calls.map((call: any[]) => call[0]).filter((message: string) => message.includes('NOT ACTIVE'));
}

describe('warning about checks that need the filters block', () => {
    const checks = {
        cveCheck: { enabled: true },
        licenses: { blocked: ['GPL-3.0'] },
        packageAge: { enabled: true, minPackageAgeDays: 7 },
        authorFilter: { enabled: true },
        signatures: { enabled: true },
        provenance: { enabled: true },
    };

    it('names every check set under middlewares only', () => {
        const [warning] = startupWarnings({ middlewares: { 'security-filter': checks } });
        expect(warning).toContain('cveCheck, licenses, packageAge, authorFilter, signatures, provenance.');
    });

    it('names only the checks the filters block lacks', () => {
        const [warning] = startupWarnings({
            filters: { 'security-filter': { ...checks, cveCheck: { enabled: false } } },
            middlewares: { 'security-filter': checks },
        });
        expect(warning).toContain('NOT ACTIVE: cveCheck. ');
    });

    it('is silent when both blocks agree, and for name rules in the middleware alone', () => {
        expect(startupWarnings({ filters: { 'security-filter': checks }, middlewares: { 'security-filter': checks } })).toEqual([]);
        expect(startupWarnings({ middlewares: { 'security-filter': { blockedPatterns: ['^evil-'] } } })).toEqual([]);
    });
});

describe('documented configurations', () => {
    const documented: [string, any][] = [];
    for (const file of fs.readdirSync(path.join(ROOT, 'examples'), { recursive: true, encoding: 'utf8' })) {
        // docker-compose.yaml is not a Verdaccio config
        if (file.endsWith('.yaml') && !file.endsWith('docker-compose.yaml')) {
            documented.push([`examples/${file}`, yaml.load(fs.readFileSync(path.join(ROOT, 'examples', file), 'utf8'))]);
        }
    }
    for (const file of ['README.md', 'DUAL-LAYER-ARCHITECTURE.md']) {
        const blocks = fs.readFileSync(path.join(ROOT, file), 'utf8').matchAll(/^```yaml\n([\s\S]*?)^```/gm);
        for (const [, block] of blocks) {
            if (/^middlewares:/m.test(block)) {
                documented.push([`${file}: block ${documented.length}`, yaml.load(block)]);
            }
        }
    }

    it.each(documented)('%s activates every check it sets', (_name, config) => {
        expect(startupWarnings(config)).toEqual([]);
    });
});
