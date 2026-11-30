import { ProvenanceChecker, ProvenanceResult } from '../src/lib/provenance-checker';

const SLSA = 'https://slsa.dev/provenance/v1';

type VersionSpec = { provenance?: boolean | string; time?: string };

/** A packument whose versions carry an attestation when `provenance` is set (true = SLSA, string = that type). */
function pkg(versions: Record<string, VersionSpec>): any {
    const time: Record<string, string> = {};
    const manifests = Object.fromEntries(Object.entries(versions).map(([version, spec]) => {
        if (spec.time) {
            time[version] = spec.time;
        }
        const predicateType = spec.provenance === true ? SLSA : spec.provenance;
        const dist: Record<string, unknown> = { integrity: `sha512-${version}` };
        if (predicateType) {
            dist.attestations = { url: `https://registry.npmjs.org/-/npm/v1/attestations/lib@${version}`, provenance: { predicateType } };
        }
        return [version, { name: 'lib', version, dist }];
    }));
    return { name: 'lib', versions: manifests, time };
}

function byVersion(results: ProvenanceResult[]): Record<string, ProvenanceResult> {
    return Object.fromEntries(results.map(result => [result.version, result]));
}

describe('ProvenanceChecker', () => {
    it('is disabled by default', () => {
        expect(new ProvenanceChecker().enabled).toBe(false);
        expect(new ProvenanceChecker({ enabled: false }).enabled).toBe(false);
    });

    it('treats every version with provenance as present', () => {
        const results = new ProvenanceChecker({ enabled: true }).check(pkg({
            '1.0.0': { provenance: true, time: '2024-01-01T00:00:00Z' },
            '2.0.0': { provenance: true, time: '2024-06-01T00:00:00Z' },
        }));

        expect(results).toEqual([
            { version: '1.0.0', status: 'present', allowed: true, warn: false },
            { version: '2.0.0', status: 'present', allowed: true, warn: false },
        ]);
    });

    it('flags a version without provenance published after the first one with it', () => {
        const results = byVersion(new ProvenanceChecker({ enabled: true }).check(pkg({
            '1.0.0': { provenance: true, time: '2024-01-01T00:00:00Z' },
            '2.0.0': { time: '2024-06-01T00:00:00Z' },
        })));

        expect(results['2.0.0']).toEqual({ version: '2.0.0', status: 'downgrade', allowed: false, warn: false, reason: 'Provenance downgrade' });
        expect(results['1.0.0'].allowed).toBe(true);
    });

    it('keeps versions published before provenance started', () => {
        const results = byVersion(new ProvenanceChecker({ enabled: true }).check(pkg({
            '0.9.0': { time: '2023-01-01T00:00:00Z' },
            '1.0.0': { provenance: true, time: '2024-01-01T00:00:00Z' },
        })));

        expect(results['0.9.0']).toEqual({ version: '0.9.0', status: 'present', allowed: true, warn: false });
    });

    it('treats a version without a publish time as a downgrade', () => {
        const results = byVersion(new ProvenanceChecker({ enabled: true }).check(pkg({
            '1.0.0': { provenance: true, time: '2024-01-01T00:00:00Z' },
            '0.1.0': {},
        })));

        expect(results['0.1.0'].status).toBe('downgrade');
    });

    it('treats every version as a downgrade when provenance versions have no publish time', () => {
        const results = byVersion(new ProvenanceChecker({ enabled: true }).check(pkg({
            '0.9.0': { time: '2000-01-01T00:00:00Z' },
            '1.0.0': { provenance: true },
        })));

        expect(results['0.9.0'].status).toBe('downgrade');
    });

    it('ignores a predicate type that is not SLSA provenance', () => {
        const results = new ProvenanceChecker({ enabled: true }).check(pkg({
            '1.0.0': { provenance: 'https://github.com/npm/attestation/tree/main/specs/publish/v0.1', time: '2024-01-01T00:00:00Z' },
        }));

        expect(results[0].status).toBe('missing');
    });

    it('marks every version missing when the package never had provenance', () => {
        const unattested = pkg({ '1.0.0': { time: '2024-01-01T00:00:00Z' }, '2.0.0': {} });

        expect(new ProvenanceChecker({ enabled: true }).check(unattested)).toEqual([
            { version: '1.0.0', status: 'missing', allowed: true, warn: false, reason: 'Missing provenance' },
            { version: '2.0.0', status: 'missing', allowed: true, warn: false, reason: 'Missing provenance' },
        ]);
        expect(new ProvenanceChecker({ enabled: true, onMissing: 'warn' }).check(unattested)[0])
            .toEqual({ version: '1.0.0', status: 'missing', allowed: true, warn: true, reason: 'Missing provenance' });
        expect(new ProvenanceChecker({ enabled: true, onMissing: 'block' }).check(unattested)[0])
            .toEqual({ version: '1.0.0', status: 'missing', allowed: false, warn: false, reason: 'Missing provenance' });
    });

    it('applies onDowngrade warn and allow', () => {
        const downgraded = pkg({
            '1.0.0': { provenance: true, time: '2024-01-01T00:00:00Z' },
            '2.0.0': { time: '2024-06-01T00:00:00Z' },
        });

        expect(byVersion(new ProvenanceChecker({ enabled: true, onDowngrade: 'warn' }).check(downgraded))['2.0.0'])
            .toEqual({ version: '2.0.0', status: 'downgrade', allowed: true, warn: true, reason: 'Provenance downgrade' });
        expect(byVersion(new ProvenanceChecker({ enabled: true, onDowngrade: 'allow' }).check(downgraded))['2.0.0'])
            .toEqual({ version: '2.0.0', status: 'downgrade', allowed: true, warn: false, reason: 'Provenance downgrade' });
    });
});
