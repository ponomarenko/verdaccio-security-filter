import * as crypto from 'crypto';
import { Version } from '@verdaccio/types';
import { RegistryKey, SignatureConfig } from '../types';
import { NPM_REGISTRY_KEYS } from './npm-keys';
import { LRUCache } from './lru-cache';

export type SignatureStatus = 'valid' | 'invalid' | 'missing';

type Signature = { keyid: string; sig: string };

export interface SignatureResult {
    allowed: boolean;
    status: SignatureStatus;
    reason?: string;
}

const REASONS: Record<SignatureStatus, string | undefined> = {
    valid: undefined,
    invalid: 'Invalid registry signature',
    missing: 'Missing registry signature',
};

/**
 * Verifies npm registry signatures (ECDSA P-256 over "<name>@<version>:<integrity>").
 * A signature by an unknown or unusable key counts as missing, so a key rotation never blocks.
 */
export class SignatureChecker {
    readonly enabled: boolean;
    readonly onMissing: 'allow' | 'warn' | 'block';
    private readonly warnOnly: boolean;
    private readonly keys: Map<string, { key: crypto.KeyObject; expires: number }>;
    // An install touches tens of thousands of versions; keys are hashed, so 100k entries stay ~10 MB.
    private readonly statuses = new LRUCache<string, SignatureStatus>(100000);

    constructor(config?: SignatureConfig) {
        this.enabled = config?.enabled ?? false;
        this.onMissing = config?.onMissing ?? 'warn';
        this.warnOnly = config?.warnOnly ?? false;
        this.keys = new Map((config?.keys ?? NPM_REGISTRY_KEYS).map((k: RegistryKey) => [k.keyid, {
            key: crypto.createPublicKey({ key: Buffer.from(k.key, 'base64'), format: 'der', type: 'spki' }),
            expires: k.expires ? Date.parse(k.expires) : Infinity,
        }]));
    }

    check(name: string, data: Version, publishedAt?: string): SignatureResult {
        if (!this.enabled) {
            return { allowed: true, status: 'valid' };
        }

        const status = this.status(name, data, publishedAt);
        const allowed = status === 'valid'
            || (status === 'invalid' && this.warnOnly)
            || (status === 'missing' && this.onMissing !== 'block');

        const reason = REASONS[status];
        return reason ? { allowed, status, reason } : { allowed, status };
    }

    private status(name: string, data: Version, publishedAt?: string): SignatureStatus {
        const integrity = data.dist?.integrity;
        const signatures = (data.dist as { signatures?: Signature[] } | undefined)?.signatures ?? [];
        const cacheKey = crypto.createHash('sha256')
            .update(JSON.stringify([name, data.version, integrity, publishedAt, signatures.map(s => [s.keyid, s.sig])]))
            .digest('base64');

        let status = this.statuses.get(cacheKey);
        if (status === undefined) {
            status = this.verify(`${name}@${data.version}:${integrity}`, integrity, signatures, publishedAt);
            this.statuses.set(cacheKey, status);
        }
        return status;
    }

    private verify(message: string, integrity: string | undefined, signatures: Signature[], publishedAt?: string): SignatureStatus {
        const published = publishedAt ? Date.parse(publishedAt) : NaN;
        const usable = signatures.flatMap(s => {
            const key = this.keys.get(s.keyid);
            // An expired key only vouches for versions published before it expired.
            const inDate = key && (key.expires === Infinity || published < key.expires);
            return key && inDate ? [{ key: key.key, sig: s.sig }] : [];
        });

        if (!integrity || usable.length === 0) {
            return 'missing';
        }

        const valid = usable.some(({ key, sig }) => {
            try {
                return crypto.verify('sha256', Buffer.from(message), key, Buffer.from(sig, 'base64'));
            } catch {
                return false;
            }
        });
        return valid ? 'valid' : 'invalid';
    }
}
