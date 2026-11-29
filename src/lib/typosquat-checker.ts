import { TyposquatConfig } from '../types';
import { POPULAR_PACKAGES, KNOWN_PACKAGES } from './popular-packages';
import { LRUCache } from './lru-cache';

type Match = { target: string; distance: number } | null;

export interface TyposquatResult {
    allowed: boolean;
    reason?: string;
    target?: string;
    distance?: number;
    warnOnly?: boolean;
}

/**
 * Flags package names one or two typos away from a popular or protected package.
 */
export class TyposquatChecker {
    private readonly enabled: boolean;
    private readonly maxDistance: number;
    private readonly minLength: number;
    private readonly warnOnly: boolean;
    private readonly targets: string[];
    private readonly skip: Set<string>;
    private readonly ignore: Set<string>;
    // Searching ~1000 targets costs ~0.3ms; npm asks for the same names again and again.
    private readonly matches = new LRUCache<string, Match>(5000);

    constructor(
        config?: TyposquatConfig,
        popular: readonly string[] = POPULAR_PACKAGES,
        known: readonly string[] = KNOWN_PACKAGES
    ) {
        this.enabled = config?.enabled ?? false;
        this.maxDistance = config?.maxDistance ?? 1;
        this.minLength = config?.minLength ?? 5;
        this.warnOnly = config?.warnOnly ?? false;
        const lower = (names: readonly string[] = []) => names.map(n => n.toLowerCase());
        this.targets = [...new Set([...lower(popular), ...lower(config?.protectedNames)])];
        this.skip = new Set([...this.targets, ...lower(known)]);
        this.ignore = new Set(lower(config?.ignore));
    }

    check(packageName: string): TyposquatResult {
        const name = packageName.toLowerCase();
        if (!this.enabled || name.length < this.minLength || this.ignore.has(name) || this.skip.has(name)) {
            return { allowed: true };
        }

        let match = this.matches.get(name);
        if (match === undefined) {
            match = this.findTarget(name);
            this.matches.set(name, match);
        }

        if (!match) {
            return { allowed: true };
        }

        return {
            allowed: this.warnOnly,
            reason: `Possible typosquat of "${match.target}" (distance ${match.distance})`,
            target: match.target,
            distance: match.distance,
            warnOnly: this.warnOnly,
        };
    }

    private findTarget(name: string): Match {
        for (const target of this.targets) {
            if (Math.abs(target.length - name.length) > this.maxDistance) {
                continue;
            }
            const distance = osaDistance(name, target, this.maxDistance);
            if (distance <= this.maxDistance) {
                return { target, distance };
            }
        }
        return null;
    }

    getSummary(): { enabled: boolean; maxDistance: number; minLength: number; targets: number; warnOnly: boolean } {
        return {
            enabled: this.enabled,
            maxDistance: this.maxDistance,
            minLength: this.minLength,
            targets: this.targets.length,
            warnOnly: this.warnOnly,
        };
    }
}

/**
 * Optimal string alignment distance (Levenshtein plus adjacent swaps).
 * Returns max + 1 as soon as the distance is known to exceed max.
 */
function osaDistance(a: string, b: string, max: number): number {
    let prev2: number[] = [];
    let prev = Array.from({ length: b.length + 1 }, (_, j) => j);

    for (let i = 1; i <= a.length; i++) {
        const row = [i];
        let rowMin = i;
        for (let j = 1; j <= b.length; j++) {
            const cost = a[i - 1] === b[j - 1] ? 0 : 1;
            let d = Math.min(prev[j] + 1, row[j - 1] + 1, prev[j - 1] + cost);
            if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
                d = Math.min(d, prev2[j - 2] + 1);
            }
            row.push(d);
            rowMin = Math.min(rowMin, d);
        }
        if (rowMin > max) {
            return max + 1;
        }
        prev2 = prev;
        prev = row;
    }

    return prev[b.length];
}
