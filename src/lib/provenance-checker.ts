import { Package } from '@verdaccio/types';
import { ProvenanceConfig } from '../types';

export type ProvenanceStatus = 'present' | 'downgrade' | 'missing';

export interface ProvenanceResult {
    version: string;
    status: ProvenanceStatus;
    /** False when the configured action for the status is `block`. */
    allowed: boolean;
    /** True when the configured action for the status is `warn`. */
    warn: boolean;
    reason?: string;
}

type Action = 'allow' | 'warn' | 'block';

const SLSA_PROVENANCE = 'https://slsa.dev/provenance/';

const REASONS: Record<ProvenanceStatus, string | undefined> = {
    present: undefined,
    downgrade: 'Provenance downgrade',
    missing: 'Missing provenance',
};

/**
 * Classifies the versions of a packument by npm provenance attestations (presence only; the Sigstore
 * bundle is not verified). Attestations in the registry are immutable, so the packument alone shows
 * whether a package stopped publishing with provenance: no state is kept between requests.
 */
export class ProvenanceChecker {
    readonly enabled: boolean;
    private readonly actions: Record<ProvenanceStatus, Action>;

    constructor(config?: ProvenanceConfig) {
        this.enabled = config?.enabled ?? false;
        this.actions = {
            present: 'allow',
            downgrade: config?.onDowngrade ?? 'block',
            missing: config?.onMissing ?? 'allow',
        };
    }

    check(pkg: Package): ProvenanceResult[] {
        const versions = Object.entries(pkg.versions || {}).map(([version, data]) => ({
            version,
            attested: hasProvenance(data),
            published: Date.parse((pkg.time as Record<string, string> | undefined)?.[version] ?? ''),
        }));

        const attested = versions.filter(v => v.attested);
        // A provenance version without a publish time could be the first one: start the baseline at the beginning.
        const baseline = Math.min(...attested.map(v => (Number.isNaN(v.published) ? -Infinity : v.published)));

        return versions.map(({ version, attested: hasIt, published }) => {
            let status: ProvenanceStatus;
            if (attested.length === 0) {
                status = 'missing';
            } else if (hasIt) {
                status = 'present';
            } else {
                // Unknown publish time counts as the latest: fail towards checking.
                status = (Number.isNaN(published) ? Infinity : published) > baseline ? 'downgrade' : 'present';
            }
            return this.result(version, status);
        });
    }

    private result(version: string, status: ProvenanceStatus): ProvenanceResult {
        const action = this.actions[status];
        const reason = REASONS[status];
        const result: ProvenanceResult = { version, status, allowed: action !== 'block', warn: action === 'warn' };
        return reason ? { ...result, reason } : result;
    }
}

function hasProvenance(data: unknown): boolean {
    const predicateType = (data as { dist?: { attestations?: { provenance?: { predicateType?: unknown } } } } | undefined)
        ?.dist?.attestations?.provenance?.predicateType;
    return typeof predicateType === 'string' && predicateType.startsWith(SLSA_PROVENANCE);
}
