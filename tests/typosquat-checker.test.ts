import { TyposquatChecker } from '../src/lib/typosquat-checker';
import { POPULAR_PACKAGES, KNOWN_PACKAGES } from '../src/lib/popular-packages';
import { TyposquatConfig } from '../src/types';

describe('TyposquatChecker', () => {
    const popular = ['lodash', 'express', 'react', '@types/node'];
    const known = ['preact'];
    const make = (config: Partial<TyposquatConfig> = {}) =>
        new TyposquatChecker({ enabled: true, ...config }, popular, known);

    it('flags a swap of two adjacent letters as distance 1', () => {
        expect(make().check('lodahs')).toEqual({
            allowed: false,
            reason: 'Possible typosquat of "lodash" (distance 1)',
            target: 'lodash',
            distance: 1,
            warnOnly: false,
        });
    });

    it.each(['expres', 'lodashh', 'lodas'])('flags %s (deletion / insertion)', name => {
        expect(make().check(name).allowed).toBe(false);
    });

    it.each(['react', 'lodash'])('allows %s because it is a target itself', name => {
        expect(make().check(name).allowed).toBe(true);
    });

    it('allows an established package close to a target', () => {
        expect(make().check('preact').allowed).toBe(true);
    });

    it('does not check names shorter than minLength', () => {
        expect(make().check('reac').allowed).toBe(true);
    });

    it('allows names in ignore', () => {
        expect(make({ ignore: ['lodahs'] }).check('lodahs').allowed).toBe(true);
    });

    it('protects names from protectedNames', () => {
        const result = make({ protectedNames: ['acme-core'] }).check('acme-cor');
        expect(result.allowed).toBe(false);
        expect(result.target).toBe('acme-core');
    });

    it('ignore wins over a protected near-match', () => {
        expect(make({ protectedNames: ['acme-core'], ignore: ['acme-cor'] }).check('acme-cor').allowed).toBe(true);
    });

    it('allows with the reason in warnOnly mode', () => {
        const result = make({ warnOnly: true }).check('lodahs');
        expect(result).toMatchObject({ allowed: true, warnOnly: true, target: 'lodash' });
        expect(result.reason).toContain('typosquat');
    });

    it('allows everything when disabled', () => {
        expect(new TyposquatChecker({ enabled: false }, popular, known).check('lodahs').allowed).toBe(true);
        expect(new TyposquatChecker(undefined, popular, known).check('lodahs').allowed).toBe(true);
    });

    it('compares scoped names as full names', () => {
        expect(make().check('@types/nod').target).toBe('@types/node');
        expect(make().check('@acme/lodahs').allowed).toBe(true);
    });

    it('compares case-insensitively', () => {
        expect(make().check('Lodahs').target).toBe('lodash');
    });

    it('honours maxDistance', () => {
        expect(make().check('lodaxx').allowed).toBe(true);
        expect(make({ maxDistance: 2 }).check('lodaxx')).toMatchObject({ allowed: false, distance: 2 });
    });

    it('searches the targets once per name', () => {
        const checker = make({ warnOnly: true });
        const search = jest.spyOn(checker as any, 'findTarget');

        const first = checker.check('lodahs');
        const second = checker.check('Lodahs');
        checker.check('zzzzzz');
        checker.check('zzzzzz');

        expect(second).toEqual(first);
        expect(search).toHaveBeenCalledTimes(2);
    });

    it('uses the bundled lists by default', () => {
        const checker = new TyposquatChecker({ enabled: true });
        expect(checker.check('expresss').target).toBe('express');
        expect(checker.check('preact').allowed).toBe(true);
        expect(checker.getSummary()).toEqual({
            enabled: true, maxDistance: 1, minLength: 5, targets: POPULAR_PACKAGES.length, warnOnly: false,
        });
        expect(KNOWN_PACKAGES).toContain('preact');
    });
});
