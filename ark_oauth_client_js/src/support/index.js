/**
 * Ark Support: the lexicon of known issues that ships with this package, and the matcher over it.
 *
 *   import { diagnose, formatReport } from 'ark-oauth-client-js/support';
 *
 *   const report = diagnose('https://app.example.com/signin-oidc?code=…&state=…&iss=https%3A%2F%2Fidp.example.com%2Fmy_idp', { status: 403 });
 *   console.log(formatReport(report, 'browser'));
 *
 * Everything here is local and deterministic: nothing is sent anywhere, and the same text gives the
 * same answer in the server and in every client library (.NET, Python, Node, Rust, this one).
 *
 * The lexicon is text, and larger than the rest of the client. An app that never imports from here
 * does not carry it: the client itself loads it on demand, only when a sign-in or discovery has
 * already failed (see `./hint.js`).
 */
import lexicon from './lexicon.js';
import { diagnoseWith, formatReport as format } from './matcher.js';

// The skills are handed out as they are, and a report shares their arrays. Frozen, so that nothing
// a caller does to one answer can change the next.
function deepFreeze(value) {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const inner of Object.values(value)) deepFreeze(inner);
  }
  return value;
}
deepFreeze(lexicon);

/** Raised when the shape of the lexicon changes, not when a skill is added. */
export const LEXICON_VERSION = lexicon.version;
/** The day the lexicon was last added to, `YYYY-MM-DD`. */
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
 *   diagnose(text, { status: 403, library: 'browser', max: 5 })
 *   diagnose(text, 403, 'browser', 5)        // the same, in the order the other ports take them
 *
 * `library` is `server`, `dotnet`, `python`, `node`, `browser` or `rust`: where it was seen. It is
 * not assumed to be this one, because what is pasted here was often seen somewhere else.
 *
 * @returns {{ lexicon_version: number, matches: object[] }} `matches` is empty when nothing is known.
 */
export function diagnose(text, status, library, max) {
  const options = status !== null && typeof status === 'object' ? status : { status, library, max };
  return diagnoseWith(lexicon, text, options);
}

/**
 * A report as text for a person: `formatReport(report, 'browser')` or
 * `formatReport(report, { library: 'browser' })`. Without a library, each fix lists every
 * library's setting.
 */
export function formatReport(report, library = null) {
  return format(report, library !== null && typeof library === 'object' ? library.library : library);
}
