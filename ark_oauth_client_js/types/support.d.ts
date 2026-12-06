// Type definitions for ark-oauth-client-js/support: the Ark Support lexicon and its matcher.
//
// The reports and skills are JSON that people and agents pass between tools written in different
// languages, so their field names are snake_case here as everywhere else.

/** Where an observation was seen, or where a skill can show. */
export type ArkSupportLibrary = 'server' | 'dotnet' | 'python' | 'node' | 'browser' | 'rust';

/** What matches an observation to a skill. See MATCHING.md in the repository. */
export interface ArkSupportSignal {
  /** Every term occurs in the observation (case ignored). */
  all?: readonly string[];
  /** At least one term occurs. */
  any?: readonly string[];
  /** No term occurs. */
  none?: readonly string[];
  /** The HTTP status: the one given, or its digits standing alone in the text. */
  status?: number;
  /** How much this signal alone says, 1 to 10. Default 5; 8 and above reads as a confident match. */
  weight?: number;
}

export interface ArkSupportStep {
  do: string;
  /** A command or request, with {placeholders}. Read-only. */
  run?: string;
  expect?: string;
}

export interface ArkSupportFix {
  /** developer (of the application), operator (of the identity server) or hosting. */
  who: 'developer' | 'operator' | 'hosting';
  do: string;
  /** The setting or call, per library. */
  settings?: Readonly<Partial<Record<ArkSupportLibrary, string>>>;
}

/** One known issue: how to recognise it, confirm it and fix it. */
export interface ArkSupportSkill {
  /** Stable. Quoted in logs, error hints and conversations. */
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
  /** The automated check that settles it, where one exists. This package ships none. */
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
  /** Best first. Empty when nothing is known: the matcher never guesses. */
  readonly matches: readonly ArkSupportMatch[];
}

export interface ArkDiagnoseOptions {
  /** The HTTP status, when known. */
  status?: number | string | null;
  /** Where it was seen. Not assumed to be this library. */
  library?: ArkSupportLibrary | (string & {}) | null;
  /** How many matches to return at most. Default 5. */
  max?: number;
}

/**
 * Matches what was observed (an error message, a URL from the address bar, a log line; several
 * pasted together is fine) against the lexicon. Local and deterministic: nothing is sent anywhere.
 */
export function diagnose(text: string, options?: ArkDiagnoseOptions): ArkSupportReport;
/** The same, with the arguments in the order the other ports take them. */
export function diagnose(text: string, status?: number | string | null, library?: ArkDiagnoseOptions['library'], max?: number): ArkSupportReport;

/** A report as text for a person. With a library, each fix shows that library's setting; otherwise every library's. */
export function formatReport(report: ArkSupportReport, library?: ArkDiagnoseOptions['library'] | { library?: ArkDiagnoseOptions['library'] }): string;

/** Every skill, as in the lexicon. Frozen. */
export function skills(): readonly ArkSupportSkill[];
/** One skill by its id, or null. */
export function skill(id: string): ArkSupportSkill | null;

/** The lexicon's `version` (raised when its shape changes) and `updated` (the day it was last added to). */
export function lexiconVersion(): { version: number; updated: string };
export const LEXICON_VERSION: number;
export const LEXICON_UPDATED: string;
