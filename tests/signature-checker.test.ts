import * as crypto from 'crypto';
import { SignatureChecker } from '../src/lib/signature-checker';
import { RegistryKey, SignatureConfig } from '../src/types';

describe('SignatureChecker', () => {
    const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const testKey: RegistryKey = {
        keyid: 'SHA256:test',
        key: pair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
        expires: null,
    };
    const integrity = 'sha512-abc==';
    const sign = (message: string) => crypto.sign('sha256', Buffer.from(message), pair.privateKey).toString('base64');

    const version = (overrides: Record<string, any> = {}): any => ({
        name: 'demo',
        version: '1.0.0',
        dist: {
            integrity,
            signatures: [{ keyid: 'SHA256:test', sig: sign(`demo@1.0.0:${integrity}`) }],
            ...overrides,
        },
    });
    const make = (config: Partial<SignatureConfig> = {}, keys: RegistryKey[] = [testKey]) =>
        new SignatureChecker({ enabled: true, keys, ...config });

    it('accepts a valid signature', () => {
        expect(make().check('demo', version())).toEqual({ allowed: true, status: 'valid' });
    });

    it('rejects a signature over a different integrity', () => {
        expect(make().check('demo', version({ integrity: 'sha512-evil==' }))).toEqual({
            allowed: false, status: 'invalid', reason: 'Invalid registry signature',
        });
    });

    it('rejects a garbage signature', () => {
        const data = version({ signatures: [{ keyid: 'SHA256:test', sig: 'bm90IGEgc2lnbmF0dXJl' }] });
        expect(make().check('demo', data).status).toBe('invalid');
    });

    it('treats a signature by an unknown key as missing', () => {
        const data = version({ signatures: [{ keyid: 'SHA256:other', sig: sign(`demo@1.0.0:${integrity}`) }] });
        expect(make().check('demo', data).status).toBe('missing');
    });

    it('accepts a valid signature next to one by an unknown key', () => {
        const data = version();
        data.dist.signatures.unshift({ keyid: 'SHA256:other', sig: 'eA==' });
        expect(make().check('demo', data).status).toBe('valid');
    });

    it('reports a version without signatures as missing', () => {
        expect(make().check('demo', version({ signatures: undefined }))).toEqual({
            allowed: true, status: 'missing', reason: 'Missing registry signature',
        });
    });

    it('reports a version without integrity as missing', () => {
        expect(make().check('demo', version({ integrity: undefined })).status).toBe('missing');
    });

    describe('expired keys', () => {
        const expired = { ...testKey, expires: '2025-01-29T00:00:00.000Z' };

        it('accepts versions published before expiry', () => {
            expect(make({}, [expired]).check('demo', version(), '2024-06-01T00:00:00.000Z').status).toBe('valid');
        });

        it('does not use the key for versions published after expiry', () => {
            expect(make({}, [expired]).check('demo', version(), '2025-06-01T00:00:00.000Z').status).toBe('missing');
        });

        it('does not use the key without a publish time', () => {
            expect(make({}, [expired]).check('demo', version()).status).toBe('missing');
        });

        it('uses a non-expiring key without a publish time', () => {
            expect(make().check('demo', version()).status).toBe('valid');
        });
    });

    it.each([['allow', true], ['warn', true], ['block', false]] as const)('onMissing %s → allowed %s', (onMissing, allowed) => {
        expect(make({ onMissing }).check('demo', version({ signatures: [] })).allowed).toBe(allowed);
    });

    it('defaults onMissing to warn', () => {
        expect(make().onMissing).toBe('warn');
    });

    it('allows invalid versions in warnOnly mode', () => {
        expect(make({ warnOnly: true }).check('demo', version({ integrity: 'sha512-evil==' }))).toMatchObject({
            allowed: true, status: 'invalid',
        });
    });

    it('allows everything when disabled', () => {
        const checker = new SignatureChecker({ enabled: false, keys: [testKey] });
        expect(checker.enabled).toBe(false);
        expect(checker.check('demo', version({ integrity: 'sha512-evil==' })).allowed).toBe(true);
    });

    it('verifies a real npm signature with the bundled keys', () => {
        const lodash: any = {
            name: 'lodash',
            version: '4.17.21',
            dist: {
                integrity: 'sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg==',
                signatures: [{
                    keyid: 'SHA256:jl3bwswu80PjjokCgh0o2w5c2U4LhQAE57gj9cz1kzA',
                    sig: 'MEUCIF3Yithbtmy1aEBNlfNWbLswAfPIyQUuNUGARD3Ex2t4AiEA6TlN2ZKJCUpS/Sf2Z6MduF1BNSvayHIpu5wAcICcKXw=',
                }],
            },
        };
        const checker = new SignatureChecker({ enabled: true });
        expect(checker.check('lodash', lodash, '2021-02-20T15:42:16.891Z').status).toBe('valid');
        expect(checker.check('lodash', { ...lodash, version: '4.17.20' }, '2021-02-20T15:42:16.891Z').status).toBe('invalid');
    });

    it('verifies each version once', () => {
        const checker = make();
        const verify = jest.spyOn(checker as any, 'verify');

        const data = version(); // ECDSA signatures are randomized, so build the version once
        checker.check('demo', data);
        checker.check('demo', data);

        expect(verify).toHaveBeenCalledTimes(1);
    });
});
