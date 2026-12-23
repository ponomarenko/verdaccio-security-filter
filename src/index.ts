import { IPluginMiddleware, IPluginStorageFilter, PluginOptions, IBasicAuth, IStorageManager, Package, Version } from '@verdaccio/types';
import * as semver from 'semver';
import { readFileSync } from 'fs';
import { join } from 'path';
import { Application, Request, Response, NextFunction } from 'express';

import { SecurityConfig, SecurityRules, VersionRangeRule } from './types';
import { SecurityLogger } from './lib/logger';
import { MetricsCollector } from './lib/metrics';
import { WhitelistChecker } from './lib/whitelist-checker';
import { CVEChecker } from './lib/cve-checker';
import { LicenseChecker } from './lib/license-checker';
import { PackageAgeChecker } from './lib/package-age-checker';
import { AuthorChecker } from './lib/author-checker';
import { TyposquatChecker, TyposquatResult } from './lib/typosquat-checker';
import { SignatureChecker } from './lib/signature-checker';
import { ProvenanceChecker, ProvenanceResult } from './lib/provenance-checker';
import { LRUCache } from './lib/lru-cache';
import { WebhookNotifier } from './lib/webhook';

// package.json sits next to both src/ and build/, and is always part of the published package.
const PLUGIN_VERSION: string = JSON.parse(readFileSync(join(__dirname, '..', 'package.json'), 'utf8')).version;

/**
 * Whole-package blocks decided in filter_metadata, by package name. Module-level because
 * Verdaccio creates one plugin instance for `filters` and another for `middlewares`,
 * and the middleware is the only place that can still change the HTTP response.
 */
const filterBlocks = new LRUCache<string, { security: Record<string, any>; at: number }>(1000);
/**
 * When a warning ("<kind>|<package>") was last logged and sent. Shared by the filter and the middleware
 * instance, so a warning both layers see (typosquatting) is reported once.
 */
const warnedAt = new LRUCache<string, number>(10000);
const WARN_REPEAT_MS = 10 * 60 * 1000;
/** How long a decision about a package's removed versions is trusted for tarball requests. */
const TARBALL_DECISION_MS = 5 * 60 * 1000;
/** A failed load, or a reload for a version the decision did not know, is not repeated within this window. */
const RETRY_LOAD_MS = 30 * 1000;

/**
 * Why each version was removed, carried on the filtered metadata under a symbol: JSON.stringify skips symbol
 * keys, so the reasons never reach a client, and object spreads keep them from one step to the next.
 */
const REMOVAL_REASONS = Symbol('removalReasons');
type WithRemovalReasons = Package & { [REMOVAL_REASONS]?: Record<string, string> };

/** Checks that only filter_metadata runs; in the `middlewares` block alone they do nothing. */
const FILTER_ONLY_CHECKS: Record<string, (config?: SecurityConfig) => boolean> = {
    cveCheck: config => !!config?.cveCheck?.enabled,
    licenses: config => new LicenseChecker(config?.licenses).enabled,
    packageAge: config => !!config?.packageAge?.enabled,
    authorFilter: config => !!config?.authorFilter?.enabled,
    signatures: config => !!config?.signatures?.enabled,
    provenance: config => !!config?.provenance?.enabled,
};

interface TarballDecision {
    /** Versions filter_metadata saw; a version outside this set was published after the decision. */
    seen: Set<string>;
    /** Removed versions and the reason of the check that removed them. */
    removed: Map<string, string>;
    /** False for the placeholder stored when loading the metadata ran no filter (middleware-only setup). */
    filtered: boolean;
    at: number;
}

/**
 * What filter_metadata decided per package. The middleware refuses tarballs of removed versions: a client with
 * a lockfile downloads the pinned tarball without asking for the metadata.
 */
const tarballDecisions = new LRUCache<string, TarballDecision>(5000);
/** Metadata loads in flight, so parallel tarball requests for one package load it once. */
const metadataLoads = new Map<string, Promise<void>>();
/** Last load attempt per "<name>" (no decision) or "<name>@<version>" (version unknown to the decision). */
const loadAttempts = new LRUCache<string, { at: number; failed: boolean }>(10000);

/** Body of every 403 the plugin sends. npm prints `error`, so the reason has to be in it. */
function forbiddenBody(packageName: string, reason: string, extra: Record<string, any> = {}): Record<string, any> {
    return {
        error: `Package blocked by security filter: ${reason}`,
        package: packageName,
        reason,
        ...extra,
        timestamp: new Date().toISOString(),
    };
}

/**
 * Security Filter Plugin for Verdaccio
 * Works with both middleware and filter interfaces for complete protection
 * Compatible with Verdaccio 6.x and 7.x
 *
 * Two-layer protection:
 * - Layer 1 (filter_metadata): CVE/License/Age checks when metadata is available
 * - Layer 2 (middleware): Whitelist/Pattern/Scope checks + tarball blocking
 */
export default class SecurityFilterPlugin implements IPluginMiddleware<SecurityConfig>, IPluginStorageFilter<SecurityConfig> {
    public logger: SecurityLogger;
    public config: SecurityConfig;
    /** The whole Verdaccio config, not only this plugin's block. */
    private readonly verdaccioConfig: any;
    private readonly securityRules: SecurityRules;
    private readonly blockedPatternRegexes: RegExp[];
    private readonly metrics: MetricsCollector;
    private readonly webhook: WebhookNotifier;
    private readonly whitelistChecker: WhitelistChecker;
    private readonly cveChecker: CVEChecker;
    private readonly licenseChecker: LicenseChecker;
    private readonly packageAgeChecker: PackageAgeChecker;
    private readonly authorChecker: AuthorChecker;
    private readonly typosquatChecker: TyposquatChecker;
    private readonly signatureChecker: SignatureChecker;
    private readonly provenanceChecker: ProvenanceChecker;
    // One install hits the same name from the middleware, filter_metadata and every tarball.

    /**
     * Creates a new SecurityFilterPlugin instance
     * @param {SecurityConfig} config - Plugin configuration
     * @param {PluginOptions} options - Verdaccio plugin options
     */
    constructor(config: SecurityConfig, options: PluginOptions<SecurityConfig>) {
        this.config = config || {} as SecurityConfig;
        this.verdaccioConfig = options.config;

        // Set default error handling strategy if not provided
        if (!this.config.errorHandling) {
            this.config.errorHandling = {
                onFilterError: 'fail-open',
                onCveCheckError: 'fail-open',
            };
        }

        // Initialize enhanced logger
        this.logger = new SecurityLogger(options.logger, this.config.logger, !!this.config.dryRun);

        // Initialize the event outputs: metrics and webhook notifications
        this.webhook = new WebhookNotifier(this.config.webhook, PLUGIN_VERSION, this.logger);
        this.metrics = new MetricsCollector(this.config.metrics, !!this.config.dryRun, this.logger, this.webhook);

        // Initialize whitelist checker
        this.whitelistChecker = new WhitelistChecker(this.config.whitelist, this.logger);

        // Initialize security checkers
        this.cveChecker = new CVEChecker(this.config.cveCheck, this.logger);
        this.licenseChecker = new LicenseChecker(this.config.licenses);
        this.packageAgeChecker = new PackageAgeChecker(this.config.packageAge);
        this.authorChecker = new AuthorChecker(this.config.authorFilter);
        this.typosquatChecker = new TyposquatChecker(this.config.typosquatting);
        this.signatureChecker = new SignatureChecker(this.config.signatures);
        this.provenanceChecker = new ProvenanceChecker(this.config.provenance);

        // Security rules configuration
        this.securityRules = {
            blockedVersions: this.config.blockedVersions || [],
            blockedPatterns: this.config.blockedPatterns || [],
            allowedScopes: this.config.allowedScopes || [],
            blockedScopes: this.config.blockedScopes || [],
            versionRangeRules: this._parseVersionRangeRules(this.config.versionRangeRules || [])
        };

        // Compiled once: the patterns run on every request, and a bad one must not turn into a 500.
        this.blockedPatternRegexes = this.securityRules.blockedPatterns.flatMap(pattern => {
            try {
                return [new RegExp(pattern)];
            } catch (error: any) {
                this.logger.warn(`Invalid blocked pattern "${pattern}", skipping: ${error.message}`);
                return [];
            }
        });

        this._logInitialization();

        if (this.config.dryRun) {
            this.logger.warn('Dry-run mode is on: decisions are logged and recorded in metrics, but nothing is blocked');
        }
    }

    /**
     * Parse and validate version range rules
     * @private
     */
    private _parseVersionRangeRules(rules: VersionRangeRule[]): VersionRangeRule[] {
        return rules.map((rule, index) => {
            if (!rule.package || !rule.range || !rule.strategy) {
                this.logger.warn(`Invalid version range rule at index ${index}, skipping`);
                return null;
            }

            if (rule.strategy === 'fallback') {
                this.logger.warn(`Strategy "fallback" for ${rule.package} is deprecated and works like "block": matching versions are hidden, so npm resolves to the highest allowed one`);
            }

            // Validate semver range
            try {
                const validRange = semver.validRange(rule.range);
                if (!validRange) {
                    this.logger.warn(`Invalid semver range "${rule.range}" for ${rule.package}, skipping`);
                    return null;
                }
            } catch (error: any) {
                this.logger.warn(`Error parsing range "${rule.range}" for ${rule.package}: ${error.message}`);
                return null;
            }

            return rule;
        }).filter((rule): rule is VersionRangeRule => rule !== null);
    }

    /**
     * Log initialization details
     * @private
     */
    private _logInitialization(): void {
        const features = this._getEnabledFeatures();
        this.logger.logInit(features);

        this.logger.debug(`[Init] Config mode: ${this.config.mode || 'not set'}`);
        this.logger.debug(`[Init] Blocked versions: ${this.securityRules.blockedVersions.length}`);
        this.logger.debug(`[Init] Blocked patterns: ${this.securityRules.blockedPatterns.length}`);

        if (this.securityRules.versionRangeRules.length > 0) {
            this.logger.info('Version range rules configured:');
            this.securityRules.versionRangeRules.forEach(rule => {
                const fallback = rule.strategy === 'fallback' ? ` -> ${rule.fallbackVersion}` : '';
                this.logger.debug(`  ${rule.package} ${rule.range} [${rule.strategy}${fallback}]`);
            });
        }

        if (this.webhook.enabled) {
            this.logger.info(`Webhook notifications enabled: ${this.webhook.destination}`);
        }

        if (this.config.mode === 'whitelist') {
            const summary = this.whitelistChecker.getSummary();
            this.logger.info(`Whitelist mode: ${summary.totalPackages} packages, ${summary.totalPatterns} patterns`);
        }

        if (this.config.authorFilter?.enabled) {
            const summary = this.authorChecker.getSummary();
            this.logger.info(`Author filtering enabled: ${summary.blockedAuthors} authors, ${summary.blockedEmails} emails, ${summary.blockedRegions} regions blocked`);
        }
    }

    /**
     * Warn about checks set under `middlewares` but not under `filters`: they would silently protect nothing.
     * @private
     */
    private _warnChecksWithoutFilter(): void {
        if (!this.verdaccioConfig?.middlewares) {
            return; // not the full Verdaccio config, so nothing can be said about `filters`
        }

        const filterConfig = this.verdaccioConfig.filters?.['security-filter'];
        const inactive = Object.keys(FILTER_ONLY_CHECKS)
            .filter(check => FILTER_ONLY_CHECKS[check](this.config) && !FILTER_ONLY_CHECKS[check](filterConfig));

        if (inactive.length > 0) {
            this.logger.warn(`NOT ACTIVE: ${inactive.join(', ')}. Set under "middlewares" only, but these checks run under "filters": copy the settings to filters.security-filter in config.yaml`);
        }
    }

    /**
     * Get list of enabled features
     * @private
     */
    private _getEnabledFeatures(): string[] {
        const features: string[] = [];

        if (this.config.dryRun) features.push('dry-run');
        if (this.config.mode === 'whitelist') features.push('whitelist-mode');
        if (this.config.metrics?.enabled) features.push('metrics');
        if (this.webhook.enabled) features.push('webhook');
        if (this.config.cveCheck?.enabled) features.push('cve-checking');
        if (this.licenseChecker.enabled) features.push('license-filtering');
        if (this.config.packageAge?.enabled) features.push('package-age-verification');
        if (this.config.authorFilter?.enabled) features.push('author-filtering');
        if (this.config.typosquatting?.enabled) features.push('typosquat-detection');
        if (this.config.signatures?.enabled) features.push('registry-signatures');
        if (this.config.provenance?.enabled) features.push('provenance');
        if (this.securityRules.versionRangeRules.length > 0) features.push('version-range-rules');
        if (this.securityRules.blockedPatterns.length > 0) features.push('pattern-blocking');
        if (this.securityRules.blockedVersions.length > 0) features.push('version-blocking');
        if (this.securityRules.blockedScopes.length > 0) features.push('scope-blocking');

        return features;
    }

    /**
     * Check if package name matches blocked patterns
     * @private
     */
    private _isBlockedByPattern(packageName: string): boolean {
        return this.blockedPatternRegexes.some(regex => regex.test(packageName));
    }

    /**
     * Check if package scope is allowed
     * @private
     */
    private _isScopeAllowed(packageName: string): boolean {
        // If not a scoped package, check if allowedScopes is empty
        if (!packageName.startsWith('@')) {
            return this.securityRules.allowedScopes.length === 0;
        }

        const scope = packageName.split('/')[0];

        // Check blacklist
        if (this.securityRules.blockedScopes.includes(scope)) {
            return false;
        }

        // Check whitelist (if exists)
        if (this.securityRules.allowedScopes.length > 0) {
            return this.securityRules.allowedScopes.includes(scope);
        }

        return true;
    }

    /**
     * Get version range rule for a specific package and version
     * @private
     */
    private _getVersionRangeRule(packageName: string, version: string): VersionRangeRule | null {
        return this.securityRules.versionRangeRules.find(rule => {
            if (rule.package !== packageName) {
                return false;
            }

            try {
                return semver.satisfies(version, rule.range);
            } catch (error: any) {
                this.logger.warn(`Error checking version ${version} against range ${rule.range}: ${error.message}`);
                return false;
            }
        }) || null;
    }

    /**
     * Register Express middleware to intercept package requests
     * Intercepts both metadata and tarball requests
     */
    public register_middlewares(app: Application, auth: IBasicAuth<SecurityConfig>, storage: IStorageManager<SecurityConfig>): void {
        this.logger.info('[Middleware] Registering security filter middleware');
        this.logger.info(`[Middleware] Config mode: ${this.config.mode || 'NOT SET'}`);
        this._warnChecksWithoutFilter();

        // Middleware to intercept all package requests
        app.use(async (req: Request, res: Response, next: NextFunction): Promise<void> => {
            try {
                // Only reads are filtered; awaiting before next() on POST/PUT breaks body parsing (#31).
                // `/-/` is Verdaccio's own API (login, tokens, search), not a package.
                if ((req.method !== 'GET' && req.method !== 'HEAD') || req.url.startsWith('/-/')) {
                    return next();
                }

                // Extract package name and version from URL
                // Tarball URLs: /:package/-/:filename.tgz
                // Scoped tarball URLs: /@scope/:package/-/:filename.tgz
                // Metadata URLs: /:package or /@scope/:package
                // npm sends scoped names URL-encoded (/@scope%2fname), so decode the path first
                let path = req.url.split('?')[0];
                try {
                    path = decodeURIComponent(path);
                } catch {
                    // malformed encoding: match the raw path
                }
                const urlMatch = path.match(/^\/(@[^/]+\/)?([^/]+)(?:\/-\/([^/]+\.tgz))?/);

                if (!urlMatch) {
                    // Not a package-related request, pass through
                    this.logger.debug(`[Middleware] Non-package request: ${req.method} ${req.url}`);
                    return next();
                }

                const scope = urlMatch[1] || '';
                const packageName = scope + urlMatch[2];
                const tarballFile = urlMatch[3];

                // Extract version from tarball filename if present
                let version: string | undefined;
                if (tarballFile) {
                    // This is a tarball download request - block it immediately
                    // npm names tarballs <unscoped name>-<version>.tgz. Cutting the known name off is
                    // exact; guessing with a regex misreads names like "foo-2" and versions like "1.0.0-beta-1".
                    const filePrefix = `${urlMatch[2]}-`;
                    version = tarballFile.startsWith(filePrefix)
                        ? tarballFile.slice(filePrefix.length, -'.tgz'.length)
                        : undefined;

                    this.logger.debug(`[Middleware] TARBALL REQUEST: ${packageName}@${version || 'unknown'}`);

                    // Apply all security checks for tarball downloads
                    const blockResult = await this._checkPackageBlock(packageName, version);

                    if (blockResult.blocked) {
                        this.logger.warn(`[Middleware] [X] BLOCKED TARBALL: ${packageName}@${version || '*'} - ${blockResult.reason}`);
                        this.metrics.recordBlock(packageName, version || '*', blockResult.reason);

                        if (this.config.dryRun) {
                            return next();
                        }

                        // Return 403 Forbidden with detailed error
                        res.status(403).json(forbiddenBody(packageName, blockResult.reason, { version: version || 'all versions' }));
                        return;
                    }

                    const removedReason = version && !this.config.dryRun
                        ? await this._removedByFilter(packageName, version, storage, auth, req)
                        : null;
                    if (removedReason) {
                        this.logger.warn(`[Middleware] [X] BLOCKED TARBALL: ${packageName}@${version} - ${removedReason}`);
                        this.metrics.recordBlock(packageName, version!, removedReason);
                        res.status(403).json(forbiddenBody(packageName, removedReason, { version }));
                        return;
                    }

                    this.logger.debug(`[Middleware] [OK] ALLOWED TARBALL: ${packageName}@${version || 'unknown'}`);
                } else {
                    // This is a metadata request - intercept response and modify it
                    this.logger.debug(`[Middleware] METADATA REQUEST: ${packageName} - will intercept response`);

                    // Check if package should be blocked
                    const blockResult = await this._checkPackageBlock(packageName);

                    if (blockResult.blocked) {
                        this.logger.warn(`[Middleware] [X] BLOCKED METADATA: ${packageName} - ${blockResult.reason}`);
                        // filter_metadata never sees this request, so the event has to be recorded here.
                        this.metrics.recordBlock(packageName, '*', blockResult.reason);

                        if (this.config.dryRun) {
                            return next();
                        }

                        // 403 with the reason in `error`: npm prints it. A 200 with no versions
                        // only makes npm say "No versions available".
                        res.status(403).json(forbiddenBody(packageName, blockResult.reason, {
                            security: {
                                blocked: true,
                                reason: blockResult.reason,
                                plugin: {
                                    name: 'verdaccio-security-filter',
                                    version: PLUGIN_VERSION,
                                    mode: this.config.mode || 'blacklist',
                                },
                                blockedAt: new Date().toISOString(),
                                rules: this._getAppliedRules(packageName),
                                contact: 'Please contact your registry administrator for more information',
                            },
                        }));
                        return;
                    }

                    this.logger.debug(`[Middleware] [OK] ALLOWED METADATA: ${packageName}`);

                    if (!this.config.dryRun) {
                        // filter_metadata runs inside Verdaccio's handler, after this point. If it blocks the
                        // whole package during this request, replace the empty packument with the same 403.
                        const startedAt = Date.now();
                        const send = res.send.bind(res);
                        res.send = (body?: any) => {
                            const block = filterBlocks.get(packageName);
                            if (block && block.at >= startedAt && res.statusCode < 300) {
                                res.removeHeader('ETag');
                                res.status(403);
                                return send(JSON.stringify(forbiddenBody(packageName, block.security.reason, { security: block.security })));
                            }
                            return send(body);
                        };
                    }
                }

                // Continue to next middleware
                next();
            } catch (error: any) {
                this.logger.error(`[Middleware] Error processing request: ${error.message}`);
                next(error);
            }
        });

        this.logger.info('[Middleware] Security filter middleware registered successfully');
    }

    /**
     * Metadata for a fully blocked package: no versions, plus the reason.
     * @private
     */
    private _blockedPackage(pkg: Package, reason: string, extra: Record<string, any> = {}): Package {
        return {
            ...pkg,
            versions: {},
            'dist-tags': {},
            security: {
                blocked: true,
                reason,
                ...extra,
                plugin: {
                    name: 'verdaccio-security-filter',
                    version: PLUGIN_VERSION,
                    mode: this.config.mode || 'blacklist',
                },
                blockedAt: new Date().toISOString(),
            }
        } as Package;
    }

    /**
     * Copy of the metadata without the given versions and the dist-tags pointing at them.
     * Removed dist-tags are not re-pointed: npm resolves ranges against what is left.
     * @private
     */
    private _removeVersions(pkg: Package, removed: string[], reason: string | ((version: string) => string)): Package {
        if (removed.length === 0) {
            return pkg;
        }

        const reasons = { ...(pkg as WithRemovalReasons)[REMOVAL_REASONS] };
        for (const version of removed) {
            reasons[version] = typeof reason === 'function' ? reason(version) : reason;
        }

        const gone = new Set(removed);
        const versions = { ...pkg.versions };
        for (const version of gone) {
            delete versions[version];
        }

        const distTags = { ...pkg['dist-tags'] };
        for (const [tag, tagVersion] of Object.entries(distTags)) {
            if (gone.has(tagVersion as string)) {
                delete distTags[tag];
                this.logger.debug(`[filter_metadata] Removed dist-tag "${tag}" pointing to filtered version ${tagVersion}`);
            }
        }

        return { ...pkg, versions, 'dist-tags': distTags, [REMOVAL_REASONS]: reasons } as WithRemovalReasons;
    }

    /**
     * Run a per-version check over every version and collect the ones it rejects.
     * `first` is the result to report for the package: the latest version's if it was rejected.
     * @private
     */
    private _rejectedVersions<T extends { allowed: boolean }>(pkg: Package, check: (data: Version) => T) {
        const all = Object.entries(pkg.versions || {});
        const results = all
            .map(([version, data]) => [version, check(data)] as [string, T])
            .filter(([, result]) => !result.allowed);
        const latest = results.find(([version]) => version === pkg['dist-tags']?.latest);

        return {
            results,
            versions: results.map(([version]) => version),
            first: (latest || results[0])?.[1],
            all: all.length > 0 && results.length === all.length,
        };
    }

    /**
     * Filter package metadata before returning to client
     * This provides CVE, License, and Age checking when metadata is available
     */
    public async filter_metadata(packageInfo: Package): Promise<Package> {
        const filtered = await this._filterMetadata(packageInfo);

        if (!this.config.dryRun) {
            const left = filtered.versions || {};
            const seen = Object.keys(packageInfo.versions || {});
            const reasons = (filtered as WithRemovalReasons)[REMOVAL_REASONS] ?? {};
            tarballDecisions.set(packageInfo.name, {
                seen: new Set(seen),
                removed: new Map(seen.filter(version => !(version in left)).map(version => [version, reasons[version] ?? ''])),
                filtered: true,
                at: Date.now(),
            });

            const security = (filtered as any).security;
            if (security?.blocked) {
                // Verdaccio drops `security` from the response; hand it to the middleware instead.
                filterBlocks.set(packageInfo.name, { security, at: Date.now() });
            } else {
                // The package is no longer blocked as a whole: its old reason must not explain a removed version.
                filterBlocks.delete(packageInfo.name);
            }
            return filtered;
        }

        if (filtered === packageInfo) {
            return filtered;
        }

        // Dry-run: the decision was computed, logged and recorded above; serve the package untouched.
        const total = Object.keys(packageInfo.versions || {}).length;
        const left = Object.keys(filtered.versions || {}).length;
        this.logger.warn(`[filter_metadata] ${packageInfo.name}: would remove ${total - left} of ${total} version(s)`);
        return packageInfo;
    }

    /**
     * The actual filtering; filter_metadata decides whether its result is applied.
     * @private
     */
    private async _filterMetadata(packageInfo: Package): Promise<Package> {
        let pkg = packageInfo;
        const packageName = pkg.name;
        this.logger.debug(`[filter_metadata] --> Processing: ${packageName}`);

        try {
            // 1. Whitelist/blacklist check (basic filtering)
            const blockResult = await this._checkPackageBlock(packageName);
            if (blockResult.blocked) {
                this.logger.warn(`[filter_metadata] BLOCKED: ${packageName}@* - ${blockResult.reason}`);
                this.metrics.recordBlock(packageName, '*', blockResult.reason);

                return this._blockedPackage(pkg, blockResult.reason, { rules: this._getAppliedRules(packageName) });
            }

            // 1b. Hide versions blocked by blockedVersions / versionRangeRules / whitelist.versions, so npm
            // resolves to an allowed version instead of picking a blocked one and failing on the tarball.
            const whitelistMode = this.config.mode === 'whitelist';
            if (whitelistMode || this.securityRules.blockedVersions.length > 0 || this.securityRules.versionRangeRules.length > 0) {
                const ruleBlocked = Object.keys(pkg.versions || {}).filter(version =>
                    this._versionBlockReason(packageName, version) !== null ||
                    (whitelistMode && !this.whitelistChecker.isWhitelisted(packageName, version).allowed)
                );

                if (ruleBlocked.length > 0) {
                    this.logger.warn(`[filter_metadata] RULE FILTERED: ${packageName}: ${ruleBlocked.join(', ')}`);
                    this.metrics.recordFiltered(packageName, ruleBlocked, 'Version blocked by rules');
                    pkg = this._removeVersions(pkg, ruleBlocked, 'Version blocked by rules');
                }
            }

            // 2. CVE Check - one lookup per package, versions are matched locally
            if (this.config.cveCheck?.enabled) {
                const versions = Object.keys(pkg.versions || {});
                let vulnerableVersions: string[] = [];

                try {
                    const results = await this.cveChecker.checkVersions(packageName, versions);
                    vulnerableVersions = results.filter(result => result.isVulnerable).map(result => result.version);
                } catch (error: any) {
                    this.logger.error(`[filter_metadata] CVE check failed for ${packageName}: ${error.message}`);

                    if (this.config.errorHandling?.onCveCheckError === 'fail-closed') {
                        const reason = `CVE check failed (fail-closed mode): ${error.message}`;
                        this.metrics.recordBlock(packageName, '*', reason);

                        return this._blockedPackage(pkg, reason);
                    }
                }

                if (vulnerableVersions.length > 0 && !this.config.cveCheck.autoBlock && this._warnDue('cve', packageName)) {
                    this.logger.warn(`[filter_metadata] CVE found in ${packageName}: ${vulnerableVersions.length} vulnerable version(s), autoBlock is off`);
                    this.metrics.recordWarning(packageName, `Package has ${vulnerableVersions.length} vulnerable version(s)`, vulnerableVersions);
                }

                // If configured to auto-block, remove only the vulnerable versions -
                // other versions of the same package may not be affected.
                if (this.config.cveCheck.autoBlock && vulnerableVersions.length > 0) {
                    const reason = `Package has ${vulnerableVersions.length} vulnerable version(s)`;

                    // Every version is vulnerable - nothing safe remains, so block the whole package.
                    if (vulnerableVersions.length === versions.length) {
                        this.logger.warn(`[filter_metadata] CVE BLOCKED: ${packageName} - ${reason}`);
                        this.metrics.recordBlock(packageName, '*', reason);

                        return this._blockedPackage(pkg, reason, { vulnerableVersions });
                    }

                    this.logger.warn(`[filter_metadata] CVE FILTERED: ${packageName} - ${reason}: ${vulnerableVersions.join(', ')}`);
                    this.metrics.recordFiltered(packageName, vulnerableVersions, reason);
                    pkg = this._removeVersions(pkg, vulnerableVersions, reason);
                }
            }

            // 3. License Check - every version; only the offending ones are removed
            if (this.licenseChecker.enabled) {
                const rejected = this._rejectedVersions(pkg, data => this.licenseChecker.checkLicense(data));

                if (rejected.all) {
                    const reason = rejected.first.reason || 'License not allowed';
                    this.logger.warn(`[filter_metadata] LICENSE BLOCKED: ${packageName} - ${reason}`);
                    this.metrics.recordBlock(packageName, '*', reason);

                    return this._blockedPackage(pkg, reason, { license: rejected.first.license });
                }

                if (rejected.versions.length > 0) {
                    this.logger.warn(`[filter_metadata] LICENSE FILTERED: ${packageName}: ${rejected.versions.join(', ')}`);
                    this.metrics.recordFiltered(packageName, rejected.versions, 'License not allowed');
                    const licenseReasons = new Map(rejected.results.map(([version, result]) => [version, result.reason]));
                    pkg = this._removeVersions(pkg, rejected.versions, version => licenseReasons.get(version) || 'License not allowed');
                }
            }

            // 3b. Registry signatures - every version; invalid ones are removed
            if (this.signatureChecker.enabled) {
                // Verify under the map key, so a signed manifest copied to another version key fails.
                const statuses = Object.entries(pkg.versions || {}).map(([version, data]) => [version,
                    this.signatureChecker.check(packageName, { ...data, version }, pkg.time?.[version] as string | undefined)] as const);
                const versionsWith = (match: (r: typeof statuses[number][1]) => boolean) => statuses.filter(([, r]) => match(r)).map(([v]) => v);

                const unsigned = versionsWith(r => r.status === 'missing');
                if (unsigned.length > 0 && this.signatureChecker.onMissing === 'warn' && this._warnDue('unsigned', packageName)) {
                    this.logger.warn(`[filter_metadata] SIGNATURE WARNING: ${packageName}: ${unsigned.length} unsigned version(s)`);
                    this.metrics.recordWarning(packageName, 'Missing registry signature', unsigned);
                }

                const tolerated = versionsWith(r => r.status === 'invalid' && r.allowed);
                if (tolerated.length > 0 && this._warnDue('invalid-signature', packageName)) {
                    this.logger.warn(`[filter_metadata] SIGNATURE WARNING: ${packageName}: invalid signature on ${tolerated.join(', ')} (warn-only mode)`);
                    this.metrics.recordWarning(packageName, 'Invalid registry signature', tolerated);
                }

                const invalid = versionsWith(r => !r.allowed && r.status === 'invalid');
                const missing = versionsWith(r => !r.allowed && r.status === 'missing');
                if (statuses.length > 0 && invalid.length + missing.length === statuses.length) {
                    const reason = invalid.length > 0 ? 'Invalid registry signature' : 'Missing registry signature';
                    this.logger.warn(`[filter_metadata] SIGNATURE BLOCKED: ${packageName} - ${reason}`);
                    this.metrics.recordBlock(packageName, '*', reason);

                    return this._blockedPackage(pkg, reason);
                }

                for (const [versions, reason] of [[invalid, 'Invalid registry signature'], [missing, 'Missing registry signature']] as const) {
                    if (versions.length > 0) {
                        this.logger.warn(`[filter_metadata] SIGNATURE FILTERED: ${packageName}: ${versions.join(', ')} - ${reason}`);
                        this.metrics.recordFiltered(packageName, versions, reason);
                        pkg = this._removeVersions(pkg, versions, reason);
                    }
                }
            }

            // 3c. Provenance attestations - versions that lost provenance are removed. A whitelist entry is the
            // escape hatch in blacklist mode; in whitelist mode every served package is listed, so all are checked.
            if (this.provenanceChecker.enabled
                && !(this.config.mode !== 'whitelist' && this.config.whitelist
                    && this.whitelistChecker.isWhitelisted(packageName).allowed)) {
                // Classify on the full packument: earlier steps may have removed the first attested version,
                // which would move the baseline and let a downgrade through.
                const remaining = new Set(Object.keys(pkg.versions || {}));
                const results = this.provenanceChecker.check(packageInfo).filter(r => remaining.has(r.version));

                const warned = results.filter(r => r.warn);
                if (warned.length > 0 && this._warnDue('provenance', packageName)) {
                    this.logger.warn(`[filter_metadata] PROVENANCE WARNING: ${packageName}: ${warned.length} version(s) - ${warned[0].reason}`);
                    this.metrics.recordWarning(packageName, warned[0].reason || 'Provenance check failed', warned.map(r => r.version));
                }

                const rejected = results.filter(r => !r.allowed);
                if (results.length > 0 && rejected.length === results.length) {
                    const reason = rejected[0].reason || 'Provenance check failed';
                    this.logger.warn(`[filter_metadata] PROVENANCE BLOCKED: ${packageName} - ${reason}`);
                    this.metrics.recordBlock(packageName, '*', reason);

                    return this._blockedPackage(pkg, reason);
                }

                const byReason = new Map<string, string[]>();
                rejected.forEach((r: ProvenanceResult) => {
                    const reason = r.reason || 'Provenance check failed';
                    byReason.set(reason, [...(byReason.get(reason) ?? []), r.version]);
                });
                for (const [reason, versions] of byReason) {
                    this.logger.warn(`[filter_metadata] PROVENANCE FILTERED: ${packageName}: ${versions.join(', ')} - ${reason}`);
                    this.metrics.recordFiltered(packageName, versions, reason);
                    pkg = this._removeVersions(pkg, versions, reason);
                }
            }

            // 4. Package Age Check
            if (this.config.packageAge?.enabled) {
                // 4a. Check overall package age (minPackageAgeDays)
                const ageResult = this.packageAgeChecker.checkPackageAge(pkg);
                if (!ageResult.allowed && !ageResult.warnOnly) {
                    const reason = ageResult.reason || 'Package too new';
                    this.logger.warn(`[filter_metadata] AGE BLOCKED: ${packageName} - ${reason}`);
                    this.metrics.recordBlock(packageName, '*', reason);

                    return this._blockedPackage(pkg, reason, { ageDays: ageResult.ageDays });
                } else if (ageResult.warnOnly && this._warnDue('age', packageName)) {
                    // The checker reports a warn-only rejection as allowed with warnOnly set.
                    this.logger.warn(`[filter_metadata] AGE WARNING: ${packageName} - ${ageResult.reason} (warn-only mode)`);
                    this.metrics.recordWarning(packageName, ageResult.reason || 'Package too new');
                }

                // 4b. Check per-version age (minVersionAgeDays) — filter out versions that are too new
                if (this.config.packageAge.minVersionAgeDays) {
                    const removedVersions: string[] = [];
                    const warnedVersions: [string, string | undefined][] = [];

                    for (const version of Object.keys(pkg.versions || {})) {
                        const versionAgeResult = this.packageAgeChecker.checkVersionAge(pkg, version);
                        if (!versionAgeResult.allowed && !versionAgeResult.warnOnly) {
                            removedVersions.push(version);
                        } else if (versionAgeResult.warnOnly) {
                            warnedVersions.push([version, versionAgeResult.reason]);
                        }
                    }

                    if (warnedVersions.length > 0 && this._warnDue('version-age', packageName)) {
                        for (const [version, reason] of warnedVersions) {
                            this.logger.warn(`[filter_metadata] VERSION AGE WARNING: ${packageName}@${version} - ${reason} (warn-only mode)`);
                        }
                        this.metrics.recordWarning(packageName, 'Version too new', warnedVersions.map(([version]) => version));
                    }

                    if (removedVersions.length > 0) {
                        this.logger.warn(`[filter_metadata] VERSION AGE FILTERED: ${packageName}: ${removedVersions.join(', ')}`);
                        this.metrics.recordFiltered(packageName, removedVersions, 'Version too new');
                        pkg = this._removeVersions(pkg, removedVersions, 'Version too new');
                    }
                }
            }

            // 5. Author Filter Check
            if (this.config.authorFilter?.enabled) {
                const rejected = this._rejectedVersions(pkg, data => this.authorChecker.checkAuthor(data));

                if (rejected.versions.length > 0 && this.config.authorFilter.warnOnly && this._warnDue('author', packageName)) {
                    this.logger.warn(`[filter_metadata] AUTHOR WARNING: ${packageName}: ${rejected.versions.join(', ')} - ${rejected.first.reason} (warn-only mode)`);
                    this.metrics.recordWarning(packageName, rejected.first.reason || 'Author not allowed', rejected.versions);
                } else if (rejected.versions.length > 0) {
                    const reason = rejected.first.reason || 'Author not allowed';
                    const details = { blockedBy: rejected.first.blockedBy, authorInfo: rejected.first.authorInfo };

                    if (rejected.all) {
                        this.logger.warn(`[filter_metadata] AUTHOR BLOCKED: ${packageName} - ${reason}`);
                        this.metrics.record({
                            timestamp: new Date().toISOString(),
                            event: 'author_blocked',
                            packageName,
                            version: '*',
                            reason,
                            metadata: details,
                        });

                        return this._blockedPackage(pkg, reason, details);
                    }

                    this.logger.warn(`[filter_metadata] AUTHOR FILTERED: ${packageName}: ${rejected.versions.join(', ')}`);
                    this.metrics.recordFiltered(packageName, rejected.versions, reason, 'author_blocked', details);
                    const authorReasons = new Map(rejected.results.map(([version, result]) => [version, result.reason]));
                    pkg = this._removeVersions(pkg, rejected.versions, version => authorReasons.get(version) || reason);
                }
            }

            this.logger.debug(`[filter_metadata] [OK] ALLOWED: ${packageName}`);
            return pkg;

        } catch (error: any) {
            this.logger.error(`[filter_metadata] Error processing ${packageName}: ${error.message}`);
            const errorStrategy = this.config.errorHandling?.onFilterError || 'fail-open';

            if (errorStrategy === 'fail-closed') {
                this.logger.warn(`[filter_metadata] Error handling: fail-closed - BLOCKING ${packageName}`);
                this.metrics.recordBlock(packageName, '*', `Error during processing: ${error.message}`);

                // use original on error path
                return this._blockedPackage(packageInfo, `Error during security processing (fail-closed mode): ${error.message}`);
            }

            this.logger.warn(`[filter_metadata] Error handling: fail-open - ALLOWING ${packageName}`);
            return packageInfo;  // use original on error path
        }
    }

    /**
     * Why a specific version is blocked by blockedVersions / versionRangeRules, or null.
     * @private
     */
    private _versionBlockReason(packageName: string, version: string): string | null {
        if (this.securityRules.blockedVersions.includes(`${packageName}@${version}`)) {
            return 'Exact version match in blocklist';
        }

        const rangeRule = this._getVersionRangeRule(packageName, version);
        return rangeRule ? `Version matches blocked range: ${rangeRule.range}` : null;
    }

    /**
     * Why a tarball must be refused because filter_metadata removed its version, or null. Without a recent
     * decision that knows the version, the metadata is loaded through Verdaccio's storage, which runs
     * filter_metadata. Only for clients allowed to read the package, so an anonymous request cannot make
     * the registry call its uplink.
     */
    private async _removedByFilter(
        packageName: string,
        version: string,
        storage: unknown,
        auth: unknown,
        req: Request,
    ): Promise<string | null> {
        const isFresh = (d?: TarballDecision): d is TarballDecision => !!d && Date.now() - d.at < TARBALL_DECISION_MS;
        let decision = tarballDecisions.get(packageName);

        if (!isFresh(decision) || (decision.filtered && !decision.seen.has(version))) {
            const attemptKey = isFresh(decision) ? `${packageName}@${version}` : packageName;
            const attempt = loadAttempts.get(attemptKey);

            if (attempt && Date.now() - attempt.at < RETRY_LOAD_MS) {
                if (attempt.failed) {
                    return this._unchecked();
                }
                // Loaded a moment ago and the version was still unknown: decide with what is there.
            } else {
                if (!(await this._canAccess(packageName, version, auth, req))) {
                    return null; // Verdaccio's own route answers 401/403
                }

                try {
                    await this._loadMetadataOnce(packageName, storage, req);
                    loadAttempts.set(attemptKey, { at: Date.now(), failed: false });
                } catch (error) {
                    loadAttempts.set(attemptKey, { at: Date.now(), failed: true });
                    if (this._warnDue('tarball-check', packageName)) {
                        const message = error instanceof Error ? error.message : String(error);
                        this.logger.warn(`[Middleware] Cannot check removed versions of ${packageName}: ${message}`);
                    }
                    return this._unchecked();
                }
            }

            decision = tarballDecisions.get(packageName);
            if (!isFresh(decision)) {
                // No filter ran (middleware-only setup): remember that, so the next tarball does not load again.
                tarballDecisions.set(packageName, { seen: new Set(), removed: new Map(), filtered: false, at: Date.now() });
                return null;
            }
        }

        if (!decision.removed.has(version)) {
            return null;
        }
        // The check that removed this version; a whole-package block has no per-version reason.
        const reason = decision.removed.get(version) || filterBlocks.get(packageName)?.security?.reason;
        return reason
            ? `Version ${version} was removed by the security filter: ${reason}`
            : `Version ${version} was removed by the security filter`;
    }

    /** The answer for a tarball whose metadata could not be loaded. */
    private _unchecked(): string | null {
        return this.config.errorHandling?.onFilterError === 'fail-closed'
            ? 'Package metadata could not be checked (fail-closed mode)'
            : null;
    }

    /** Verdaccio's access check for the package; true when the auth API is not available. */
    private _canAccess(packageName: string, version: string, auth: unknown, req: Request): Promise<boolean> {
        const allowAccess = (auth as { allow_access?: (...args: unknown[]) => void } | undefined)?.allow_access;
        if (typeof allowAccess !== 'function') {
            return Promise.resolve(true);
        }
        return new Promise(resolve => {
            allowAccess.call(auth, { packageName, packageVersion: version }, (req as Request & { remote_user?: unknown }).remote_user,
                (error: unknown, allowed?: boolean) => resolve(!error && !!allowed));
        });
    }

    /** One load per package at a time; parallel requests wait for the same one. */
    private _loadMetadataOnce(packageName: string, storage: unknown, req: Request): Promise<void> {
        let load = metadataLoads.get(packageName);
        if (!load) {
            load = this._loadMetadata(packageName, storage, req).finally(() => metadataLoads.delete(packageName));
            metadataLoads.set(packageName, load);
        }
        return load;
    }

    /** Ask Verdaccio for the package metadata; its filters, including this plugin's, run on the way. */
    private async _loadMetadata(packageName: string, storage: unknown, req: Request): Promise<void> {
        const store = storage as {
            getPackageByOptions?: (options: Record<string, unknown>) => Promise<unknown>;
            getPackage?: (options: Record<string, unknown>) => unknown;
        } | undefined;

        if (typeof store?.getPackageByOptions === 'function') {
            // Verdaccio 7 (@verdaccio/store)
            await store.getPackageByOptions({
                name: packageName,
                uplinksLook: true,
                requestOptions: {
                    host: req.host,
                    protocol: req.protocol,
                    headers: req.headers,
                    remoteAddress: req.socket?.remoteAddress,
                },
            });
        } else if (typeof store?.getPackage === 'function') {
            // Verdaccio 5-6: callback API
            const getPackage = store.getPackage.bind(store);
            await new Promise<void>((resolve, reject) => {
                getPackage({
                    name: packageName,
                    uplinksLook: true,
                    req,
                    callback: (error: unknown) => (error ? reject(error) : resolve()),
                });
            });
        }
        // Another storage API: nothing to load; the tarball is served as before.
    }

    /**
     * True when a warning of this kind about the package was not reported within WARN_REPEAT_MS;
     * marks it as reported. Logs and webhook events go through here, so neither floods on every request.
     */
    private _warnDue(kind: string, packageName: string): boolean {
        const key = `${kind}|${packageName}`;
        const now = Date.now();
        if (now - (warnedAt.get(key) ?? -Infinity) < WARN_REPEAT_MS) {
            return false;
        }
        warnedAt.set(key, now);
        return true;
    }

    /**
     * Check if package should be blocked (used by middleware)
     * @private
     */
    private async _checkPackageBlock(packageName: string, version?: string): Promise<{ blocked: boolean; reason: string }> {
        // 1. Whitelist mode
        const whitelistMode = this.config.mode === 'whitelist';
        if (whitelistMode) {
            const whitelistCheck = this.whitelistChecker.isWhitelisted(packageName, version);
            if (!whitelistCheck.allowed) {
                return { blocked: true, reason: whitelistCheck.reason || 'Package is not in whitelist' };
            }
        }

        // 2. Blocked patterns
        if (this._isBlockedByPattern(packageName)) {
            return { blocked: true, reason: 'Package name matches blocked pattern' };
        }

        // 3. Scopes
        if (!this._isScopeAllowed(packageName)) {
            return { blocked: true, reason: 'Package scope not allowed' };
        }

        // 4. Name a typo away from a popular or protected package; an explicit whitelist entry wins
        const typosquat = whitelistMode ? { allowed: true } as TyposquatResult : this.typosquatChecker.check(packageName);
        if (typosquat.warnOnly && typosquat.reason) {
            if (this._warnDue('typosquat', packageName)) {
                this.logger.warn(`TYPOSQUAT WARNING: ${packageName} - ${typosquat.reason} (warn-only mode)`);
                this.metrics.recordWarning(packageName, typosquat.reason || 'Possible typosquat');
            }
        } else if (!typosquat.allowed) {
            return { blocked: true, reason: typosquat.reason! };
        }

        // 5. Exact version blocking and version range rules
        const versionReason = version ? this._versionBlockReason(packageName, version) : null;
        if (versionReason) {
            return { blocked: true, reason: versionReason };
        }

        return { blocked: false, reason: '' };
    }

    /**
     * Get applied security rules for a package
     * @private
     */
    private _getAppliedRules(packageName: string): Record<string, any> {
        const rules: Record<string, any> = {};

        // Check which rules apply to this package
        if (this.config.mode === 'whitelist') {
            rules.mode = 'whitelist';
            rules.whitelisted = false;
        }

        const blockedPattern = this.blockedPatternRegexes.find(regex => regex.test(packageName));
        if (blockedPattern) {
            rules.blockedPattern = blockedPattern.source;
        }

        if (packageName.startsWith('@')) {
            const scope = packageName.split('/')[0];
            if (this.securityRules.blockedScopes.includes(scope)) {
                rules.blockedScope = scope;
            }
            if (this.securityRules.allowedScopes.length > 0 && !this.securityRules.allowedScopes.includes(scope)) {
                rules.scopeNotInAllowedList = scope;
                rules.allowedScopes = this.securityRules.allowedScopes;
            }
        }

        if (this.config.mode !== 'whitelist') {
            const typosquat = this.typosquatChecker.check(packageName);
            if (!typosquat.allowed && typosquat.target) {
                rules.typosquat = { target: typosquat.target, distance: typosquat.distance };
            }
        }

        const versionRules = this.securityRules.versionRangeRules.filter(rule => rule.package === packageName);
        if (versionRules.length > 0) {
            rules.versionRangeRules = versionRules.map(rule => ({
                range: rule.range,
                strategy: rule.strategy,
                reason: rule.reason,
            }));
        }

        return rules;
    }

    /**
     * Cleanup plugin resources
     * Should be called when Verdaccio shuts down
     */
    destroy(): void {
        warnedAt.clear();
        tarballDecisions.clear();
        loadAttempts.clear();
        this.logger.info('[Cleanup] Shutting down security filter plugin');

        try {
            this.cveChecker.destroy();
            this.metrics.cleanup();
            this.logger.info('[Cleanup] Plugin resources cleaned up successfully');
        } catch (error: any) {
            this.logger.error(`[Cleanup] Error during cleanup: ${error.message}`);
        }
    }
}

// Export utility classes for testing
export { SecurityLogger } from './lib/logger';
export { MetricsCollector } from './lib/metrics';
export { WebhookNotifier } from './lib/webhook';
export { WhitelistChecker } from './lib/whitelist-checker';
export { CVEChecker } from './lib/cve-checker';
export { LicenseChecker } from './lib/license-checker';
export { PackageAgeChecker } from './lib/package-age-checker';
export { AuthorChecker } from './lib/author-checker';
export { TyposquatChecker } from './lib/typosquat-checker';
export { SignatureChecker } from './lib/signature-checker';
export { ProvenanceChecker } from './lib/provenance-checker';

export * from './types';
