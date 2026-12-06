/**
 * Type declarations for Ark Support: `ark-oauth-client-node/support`, and `support` on the package root.
 *
 * The field names of a skill, a match and a report are the lexicon's own (snake_case) in every
 * language, because they are JSON that people and agents pass from one tool to the next.
 */

/** Where an issue can show, as the lexicon spells it. */
export type ArkSupportLibrary = 'server' | 'dotnet' | 'python' | 'node' | 'browser' | 'rust';

/** What matches an observation to a skill. See agents/agent-002-support/MATCHING.md. */
export interface ArkSupportSignal {
  /** Every term occurs in the observation (case ignored). */
  readonly all?: readonly string[];
  /** At least one term occurs. */
  readonly any?: readonly string[];
  /** No term occurs. */
  readonly none?: readonly string[];
  /** The HTTP status: the one given, or its digits standing alone in the text when none was. */
  readonly status?: number;
  /** How much this signal alone says, 1 to 10. Default 5; 8 and above reads as a confident match. */
  readonly weight?: number;
}

export interface ArkSupportStep {
  readonly do: string;
  /** A command or request, with {placeholders}. Read-only. */
  readonly run?: string;
  readonly expect?: string;
}

export interface ArkSupportFix {
  /** developer: of the application. operator: of the identity server. hosting: whoever runs the proxy, firewall or platform. */
  readonly who: 'developer' | 'operator' | 'hosting';
  readonly do: string;
  /** The setting or call, per library. */
  readonly settings?: Readonly<Partial<Record<ArkSupportLibrary, string>>>;
}

/** One known issue: how to recognise it, confirm it and fix it. */
export interface ArkSupportSkill {
  /** Stable. Quoted in logs, error hints and conversations; never renamed. */
  readonly id: string;
  readonly title: string;
  readonly area: string;
  /** Where the issue can show. `*` is every library and the server. */
  readonly libraries: ReadonlyArray<ArkSupportLibrary | '*'>;
  /** Where the fix is made. */
  readonly side: 'client' | 'server' | 'hosting';
  readonly severity: 'blocker' | 'degraded' | 'notice';
  /** What it is usually taken for. */
  readonly looks_like: string;
  readonly symptoms: readonly string[];
  readonly signals: readonly ArkSupportSignal[];
  readonly cause: string;
  readonly confirm: readonly ArkSupportStep[];
  /** The automated check that settles it, where one exists. */
  readonly probe?: string | null;
  readonly fix: readonly ArkSupportFix[];
  readonly avoid: readonly string[];
  readonly standards?: readonly string[];
  /** Paths in the repository. */
  readonly docs?: readonly string[];
  readonly since?: string;
  readonly fixed_in?: string;
}

/** A skill that matched an observation. */
export interface ArkSupportMatch {
  readonly id: string;
  readonly title: string;
  /** `high` from a score of 8, `medium` from 5, otherwise `low`. */
  readonly confidence: 'high' | 'medium' | 'low';
  readonly score: number;
  readonly area: string;
  readonly side: 'client' | 'server' | 'hosting';
  readonly severity: 'blocker' | 'degraded' | 'notice';
  readonly looks_like: string;
  readonly cause: string;
  readonly confirm: readonly ArkSupportStep[];
  readonly probe: string | null;
  readonly fix: readonly ArkSupportFix[];
  readonly avoid: readonly string[];
  readonly standards: readonly string[];
  readonly docs: readonly string[];
}

export interface ArkSupportReport {
  readonly lexicon_version: number;
  /** Best first. Empty when nothing matched: nothing is ever guessed. */
  readonly matches: ArkSupportMatch[];
}

export interface ArkDiagnoseOptions {
  /** The HTTP status, when known. */
  status?: number | null;
  /** Where it was seen. Leaves out the skills that cannot show there. Not assumed to be `node`. */
  library?: ArkSupportLibrary | string | null;
  /** How many matches to return at most. Default 5. */
  max?: number;
}

/** The name this library goes by in the lexicon. */
export const LIBRARY: 'node';
/** Raised when the shape of the lexicon changes, not when a skill is added. */
export const LEXICON_VERSION: number;
/** The day the lexicon was last added to, as `YYYY-MM-DD`. */
export const LEXICON_UPDATED: string;
/** The lexicon's `version` and `updated`. */
export function lexiconVersion(): { version: number; updated: string };

/**
 * Matches what was observed (an error message, an address, a log line, a response body) against
 * the lexicon. No network, no clock, no configuration: the same text gives the same answer in
 * every Ark library.
 */
export function diagnose(text: string, options?: ArkDiagnoseOptions): ArkSupportReport;
/** Every skill, as in the lexicon. Frozen. */
export function skills(): readonly ArkSupportSkill[];
/** One skill by its id, or null. */
export function skill(id: string): ArkSupportSkill | null;
/** A report as text for a person. With a library named, each fix shows that library's setting; otherwise every library's. */
export function formatReport(report: ArkSupportReport, library?: string | null): string;
/** One skill in full, as text: what `ark-doctor --skill <id>` prints. */
export function formatSkill(skill: ArkSupportSkill, library?: string | null): string;

/** The probe's id, as a skill's `probe` field names it. */
export const CALLBACK_PROBE: 'callback-query-url';
/** The skill a blocked probe settles. */
export const CALLBACK_PROBE_SKILL: 'callback-403-firewall-iss';

export interface ArkCallbackProbeResult {
  probe: 'callback-query-url';
  /** true: the link is refused and the same request without it is not. false: the link is not refused. null: not settled; `note` says why. */
  blocked: boolean | null;
  /** The status of the request whose query string links to the issuer; null when it got no answer. */
  with_link: number | null;
  /** The status of the same request with the issuer written without its scheme. */
  without_link: number | null;
  skill: 'callback-403-firewall-iss' | null;
  note: string;
}

/**
 * Asks the sign-in callback whether something in front of it refuses a query string that links to
 * the identity server. Two GET requests, redirects not followed; nothing is signed in. Throws a
 * TypeError when either address is not an http or https URL.
 */
export function probeCallback(
  redirectUri: string,
  issuer: string,
  options?: { fetch?: typeof fetch; timeoutMs?: number }
): Promise<ArkCallbackProbeResult>;
