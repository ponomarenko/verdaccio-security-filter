import { Config } from '@verdaccio/types';

export interface VersionRangeRule {
    package: string;
    range: string;
    /** 'fallback' is deprecated and behaves like 'block'. */
    strategy: 'block' | 'fallback';
    /** @deprecated ignored */
    fallbackVersion?: string;
    reason?: string;
}

export interface CVECheckConfig {
    enabled: boolean;
    databases: 'osv'[];
    severity: ('low' | 'medium' | 'high' | 'critical')[];
    autoBlock: boolean;
    updateInterval?: number; // hours
    cacheDir?: string;
    url?: string; // Base URL of an OSV-compatible API (default https://api.osv.dev)
}

export interface WhitelistConfig {
    packages: string[];
    patterns: string[];
    versions?: Record<string, string>;
}

export interface LicenseConfig {
    allowed: string[];
    blocked: string[];
    requireLicense: boolean;
}

export interface LoggerConfig {
    level: 'trace' | 'debug' | 'info' | 'warn' | 'error';
    enabled: boolean;
    includeTimestamp?: boolean;
}

export interface MetricsConfig {
    enabled: boolean;
    output?: 'stdout' | 'file';
    filePath?: string;
}

export interface WebhookConfig {
    enabled: boolean;
    /** Endpoint that receives the events. `${NAME}` is replaced with the environment variable NAME. */
    url: string;
    /** 'json' posts the events as they are; 'slack' posts `{ text }` for Slack-compatible incoming webhooks. */
    format?: 'json' | 'slack';
    /** Extra request headers, e.g. Authorization. Values support `${NAME}` as well. */
    headers?: Record<string, string>;
    timeoutMs?: number;
    /** The same event is sent at most once per this many minutes; 0 sends every occurrence. */
    repeatIntervalMinutes?: number;
    /** Signs each request with HMAC-SHA256 (X-Webhook-Timestamp, X-Webhook-Signature). `${NAME}` is supported. */
    secret?: string;
    /** Which decisions are sent: 'block' (default) and/or 'warn' for warn-only decisions. */
    events?: ('block' | 'warn')[];
}

export interface ProvenanceConfig {
    enabled: boolean;
    /** A version without provenance published after the first version with it (default block). */
    onDowngrade?: 'allow' | 'warn' | 'block';
    /** Packages that never published with provenance (default allow). */
    onMissing?: 'allow' | 'warn' | 'block';
}

export interface PackageAgeConfig {
    enabled: boolean;
    minPackageAgeDays: number; // Minimum age in days for a package to be accepted
    minVersionAgeDays?: number; // Minimum age in days for a specific version to be accepted
    warnOnly?: boolean; // Only warn instead of blocking
}

export interface TyposquatConfig {
    enabled: boolean;
    maxDistance?: number; // Edits allowed; a swap of two adjacent letters counts as one (default 1)
    minLength?: number; // Shorter names are not checked (default 5)
    protectedNames?: string[]; // Extra names to protect, e.g. internal packages
    ignore?: string[]; // Names never flagged
    warnOnly?: boolean; // Only warn instead of blocking
}

/** A registry signing key, in the shape of npm's /-/npm/v1/keys endpoint. */
export interface RegistryKey {
    keyid: string;
    key: string; // Base64 SPKI DER public key
    expires: string | null;
}

export interface SignatureConfig {
    enabled: boolean;
    onMissing?: 'allow' | 'warn' | 'block'; // Versions without a verifiable signature (default warn)
    warnOnly?: boolean; // Log invalid signatures instead of removing the version
    keys?: RegistryKey[]; // Replaces the bundled npm keys
}

export interface AuthorFilterConfig {
    enabled: boolean;
    blockedAuthors?: string[]; // List of author names to block
    blockedAuthorPatterns?: string[]; // Regex patterns for author names
    blockedEmails?: string[]; // List of author email addresses to block
    blockedEmailPatterns?: string[]; // Regex patterns for author emails
    blockedEmailDomains?: string[]; // List of email domains to block (e.g., '.ru', '@yandex.ru')
    blockedRegions?: string[]; // Region codes to block based on email domain (e.g., 'ru', 'cn')
    requireVerifiedEmail?: boolean; // Require verified email from npm registry
    warnOnly?: boolean; // Only warn instead of blocking
}

export interface SecurityConfig extends Config {
    // Existing fields
    blockedVersions?: string[];
    blockedPatterns?: string[];
    allowedScopes?: string[];
    blockedScopes?: string[];
    versionRangeRules?: VersionRangeRule[];

    // Phase 2: New features
    mode?: 'blacklist' | 'whitelist';
    /** Log and record every decision, but block nothing. */
    dryRun?: boolean;
    whitelist?: WhitelistConfig;
    licenses?: LicenseConfig;
    cveCheck?: CVECheckConfig;
    logger?: LoggerConfig;
    metrics?: MetricsConfig;
    webhook?: WebhookConfig;
    provenance?: ProvenanceConfig;
    packageAge?: PackageAgeConfig;
    authorFilter?: AuthorFilterConfig;
    typosquatting?: TyposquatConfig;
    signatures?: SignatureConfig;

    // Error handling strategy
    errorHandling?: {
        onFilterError?: 'fail-open' | 'fail-closed';
        onCveCheckError?: 'fail-open' | 'fail-closed';
    };
}

export interface SecurityRules {
    blockedVersions: string[];
    blockedPatterns: string[];
    allowedScopes: string[];
    blockedScopes: string[];
    versionRangeRules: VersionRangeRule[];
}

export interface CVEVulnerability {
    id: string;
    severity: 'low' | 'medium' | 'high' | 'critical';
    summary: string;
    affectedVersions: string[];
    fixedVersion?: string;
    publishedDate: string;
    source: string;
}

export interface CVECheckResult {
    package: string;
    version: string;
    vulnerabilities: CVEVulnerability[];
    isVulnerable: boolean;
    checkedAt: string;
}

export interface MetricsData {
    timestamp: string;
    /** 'warn' events are only sent to the webhook, never written to the metrics output. */
    event: 'block' | 'author_blocked' | 'warn';
    packageName: string;
    /** A blocked version, or '*' for the whole package. Absent when metadata.versions lists removed versions. */
    version?: string;
    reason: string;
    metadata?: Record<string, any>;
    /** Set when the event was only simulated (dry-run mode). */
    dryRun?: boolean;
}

export interface AuthorInfo {
    name?: string;
    email?: string;
    url?: string;
}

export interface AuthorCheckResult {
    allowed: boolean;
    reason?: string;
    blockedBy?: 'name' | 'email' | 'domain' | 'region';
    authorInfo?: AuthorInfo;
}
