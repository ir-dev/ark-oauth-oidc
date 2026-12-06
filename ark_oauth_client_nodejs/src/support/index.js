/**
 * Ark Support: the lexicon of known issues that ships with this package, and the matcher over it.
 *
 * Paste what was seen (an error message, the address from the address bar, a log line, a response
 * body) and get the known issues it fits, each with its cause, a way to confirm it and the fix.
 * Deterministic: no model, no network, no configuration. The same lexicon and the same rules are
 * in the identity server and in every other client library, so an answer here is the answer there.
 *
 *   import { support } from 'ark-oauth-client-node';
 *
 *   const report = support.diagnose('/signin-oidc?code=…&iss=https%3A%2F%2Fidp.example.com%2Ft 403 Forbidden', { library: 'node' });
 *   console.log(support.formatReport(report, 'node'));
 *
 * The same thing from a shell is `npx ark-doctor "<what you saw>"`.
 */
import lexicon from './lexicon.js';
import { bodyLines, format, match, normalizeLibrary } from './matcher.js';

export { probeCallback, CALLBACK_PROBE, CALLBACK_PROBE_SKILL } from './probe.js';

/** The name this library goes by in the lexicon: in `libraries`, and in a fix's `settings`. */
export const LIBRARY = 'node';

/**
 * Frozen all the way down. Every caller is handed the same objects, and one that sorted a list or
 * trimmed a string in place would change the answer for everybody after it.
 */
function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value)) deepFreeze(child);
  }
  return value;
}

deepFreeze(lexicon);

/** Raised when the shape of the lexicon changes, not when a skill is added. */
export const LEXICON_VERSION = lexicon.version;
/** The day the lexicon was last added to, as `YYYY-MM-DD`. */
export const LEXICON_UPDATED = lexicon.updated;

/** The lexicon's `version` and `updated`. */
export function lexiconVersion() {
  return { version: lexicon.version, updated: lexicon.updated };
}

/** Every skill, as in the lexicon. */
export function skills() {
  return lexicon.skills;
}

/** One skill by its id, or null. */
export function skill(id) {
  return lexicon.skills.find((s) => s.id === id) ?? null;
}

/**
 * Matches what was observed against the lexicon.
 *
 * `library` is where it was seen (`server`, `dotnet`, `python`, `node`, `browser` or `rust`) and
 * leaves out the skills that cannot show there. It is not assumed to be this library: an error
 * pasted here may come from anywhere.
 *
 * The report's field names are the lexicon's own (`lexicon_version`, `looks_like`), in every
 * language, because it is JSON that people and agents pass from one tool to the next.
 *
 * @param {string} text
 * @param {{ status?: number|null, library?: string|null, max?: number }} [options]
 * @returns {{ lexicon_version: number, matches: object[] }}
 */
export function diagnose(text, options = {}) {
  return match(lexicon, text, options);
}

/**
 * A report as text for a person. With a library named, each fix shows that library's setting;
 * otherwise every library's.
 */
export function formatReport(report, library = null) {
  return format(report, library, '`ark-doctor --list` shows everything that is known.');
}

/** One skill in full, as text: what `ark-doctor --skill <id>` prints. */
export function formatSkill(entry, library = null) {
  const lines = [`${entry.title} (${entry.id})`, `   Area: ${entry.area}. Fixed on the ${entry.side} side. Severity: ${entry.severity}.`];
  for (const symptom of entry.symptoms ?? []) lines.push(`   Symptom: ${symptom}`);
  lines.push(...bodyLines(entry, normalizeLibrary(library)));
  if (entry.probe) lines.push(`   Probe: ${entry.probe}`);
  if (entry.standards?.length) lines.push(`   Standards: ${entry.standards.join(', ')}`);
  return lines.join('\n');
}
