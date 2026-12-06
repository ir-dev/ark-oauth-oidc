/**
 * The matcher of Ark Support: an observation in, the known issues it fits out.
 *
 * The rules are agents/agent-002-support/MATCHING.md in the repository, and every implementation
 * (the identity server, and the .NET, Python, Node, browser and Rust clients) follows them to the
 * letter, so the same text gets the same answer whichever of them is asked. That is why there is no
 * regular expression here, no locale, no clock and no network: each of those answers differently
 * somewhere.
 *
 * This file knows nothing of the lexicon that ships with the package. ./index.js binds the two.
 */

/** The weight of a signal that names none. */
const DEFAULT_WEIGHT = 5;
/** What further matching signals can add to the best one. */
const MAX_EXTRA = 3;

const isHexDigit = (code) =>
  (code >= 48 && code <= 57) || // 0-9
  (code >= 65 && code <= 70) || // A-F
  (code >= 97 && code <= 102); // a-f

const isDigit = (code) => code >= 48 && code <= 57;

/**
 * `text` with every `%XX` below 0x80 replaced by that ASCII character, in one pass.
 *
 * ASCII only, because that is all a term in the lexicon is ever written in, and because a byte
 * above 0x7f is one part of a UTF-8 sequence that only means something beside its neighbours. A
 * sequence that is not two hex digits is left as it is, and `+` stays `+`.
 */
export function percentDecode(text) {
  let out = '';
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === '%' && i + 2 < text.length && isHexDigit(text.charCodeAt(i + 1)) && isHexDigit(text.charCodeAt(i + 2))) {
      const value = parseInt(text.slice(i + 1, i + 3), 16);
      if (value < 0x80) {
        out += String.fromCharCode(value);
        i += 2;
        continue;
      }
    }
    out += text[i];
  }
  return out;
}

/** What terms are looked for in: the text, a newline, the text decoded; lower-cased. */
export function haystack(text) {
  const raw = text === null || text === undefined ? '' : String(text);
  return `${raw}\n${percentDecode(raw)}`.toLowerCase();
}

const occurs = (hay, term) => hay.includes(String(term).toLowerCase());

/** Whether `digits` appears in `hay` with no digit directly before or after it. */
export function standaloneNumber(hay, digits) {
  for (let at = hay.indexOf(digits); at >= 0; at = hay.indexOf(digits, at + 1)) {
    const end = at + digits.length;
    const before = at > 0 && isDigit(hay.charCodeAt(at - 1));
    const after = end < hay.length && isDigit(hay.charCodeAt(end));
    if (!before && !after) return true;
  }
  return false;
}

const filled = (list) => Array.isArray(list) && list.length > 0;
const given = (value) => value !== null && value !== undefined;

function signalMatches(signal, hay, status) {
  const hasAll = filled(signal.all);
  const hasAny = filled(signal.any);
  const wanted = given(signal.status) ? signal.status : null;
  // A signal that asks for nothing would match everything, so it matches nothing.
  if (!hasAll && !hasAny && wanted === null) return false;

  if (hasAll && !signal.all.every((term) => occurs(hay, term))) return false;
  if (hasAny && !signal.any.some((term) => occurs(hay, term))) return false;
  if (filled(signal.none) && signal.none.some((term) => occurs(hay, term))) return false;
  if (wanted !== null) {
    // A status the caller knows is the status. Only without one is it looked for in the text.
    if (status !== null) return status === wanted;
    return standaloneNumber(hay, String(wanted));
  }
  return true;
}

const confidenceOf = (score) => (score >= 8 ? 'high' : score >= 5 ? 'medium' : 'low');

/** `library` as the lexicon spells it, or null when none was named. */
export function normalizeLibrary(library) {
  if (!given(library)) return null;
  const name = String(library).trim().toLowerCase();
  return name === '' ? null : name;
}

/**
 * Matches an observation against a lexicon and returns the report of MATCHING.md.
 *
 * @param {{ version: number, skills: object[] }} lexicon
 * @param {string} text an error message, a URL, a log line, a response body: anything seen
 * @param {{ status?: number|null, library?: string|null, max?: number }} [options]
 */
export function match(lexicon, text, { status = null, library = null, max = 5 } = {}) {
  const hay = haystack(text);
  const where = normalizeLibrary(library);
  // A status that is not a whole number was not a status: the text is searched instead.
  const known = given(status) && status !== '' && Number.isInteger(Number(status)) ? Number(status) : null;

  const found = [];
  for (const skill of lexicon.skills ?? []) {
    const libraries = skill.libraries ?? [];
    if (where !== null && !libraries.includes('*') && !libraries.includes(where)) continue;

    let best = 0;
    let count = 0;
    for (const signal of skill.signals ?? []) {
      if (!signalMatches(signal, hay, known)) continue;
      count += 1;
      best = Math.max(best, given(signal.weight) ? signal.weight : DEFAULT_WEIGHT);
    }
    if (count > 0) found.push({ score: best + Math.min(MAX_EXTRA, count - 1), skill });
  }

  // Higher score first, then id in ordinal order: `<` on two strings compares UTF-16 code units,
  // which is what "ordinal" means in the reference implementation.
  found.sort((a, b) => b.score - a.score || (a.skill.id < b.skill.id ? -1 : a.skill.id > b.skill.id ? 1 : 0));

  const limit = Number.isFinite(Number(max)) ? Math.max(0, Math.floor(Number(max))) : 5;
  return {
    lexicon_version: lexicon.version,
    matches: found.slice(0, limit).map(({ score, skill }) => ({
      id: skill.id,
      title: skill.title,
      confidence: confidenceOf(score),
      score,
      area: skill.area,
      side: skill.side,
      severity: skill.severity,
      looks_like: skill.looks_like,
      cause: skill.cause,
      confirm: skill.confirm ?? [],
      probe: skill.probe ?? null,
      fix: skill.fix ?? [],
      avoid: skill.avoid ?? [],
      standards: skill.standards ?? [],
      docs: skill.docs ?? []
    }))
  };
}

/** One fix's settings, for the library named plus the server's, or for every library when none is. */
function settingsLines(settings, library) {
  if (!settings || typeof settings !== 'object') return [];
  return Object.keys(settings)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
    .filter((name) => library === null || name === library || name === 'server')
    .map((name) => `      ${name}: ${settings[name]}`);
}

/** The lines that describe one skill or one match, without its heading. */
export function bodyLines(entry, library) {
  const lines = [`   Looks like: ${entry.looks_like}`, `   Cause: ${entry.cause}`];
  for (const step of entry.confirm ?? []) {
    lines.push(`   Confirm: ${step.do}${step.run ? ` Run: ${step.run}` : ''}${step.expect ? ` Expect: ${step.expect}` : ''}`);
  }
  for (const fix of entry.fix ?? []) {
    lines.push(`   Fix (${fix.who}): ${fix.do}`, ...settingsLines(fix.settings, library));
  }
  for (const avoid of entry.avoid ?? []) lines.push(`   Avoid: ${avoid}`);
  if (filled(entry.docs)) lines.push(`   Docs: ${entry.docs.join(', ')}`);
  return lines;
}

/**
 * A report as text for a person, in the order MATCHING.md gives. With a library named, each fix
 * shows that library's setting (and the server's); otherwise every library's.
 *
 * @param {{ matches: object[] }} report
 * @param {string|null} [library]
 * @param {string} [whereTheListIs] how this implementation names the full list of skills
 */
export function format(report, library = null, whereTheListIs = '') {
  const matches = report?.matches ?? [];
  if (matches.length === 0) {
    return (
      'No known issue matched. Add what the page or the log said word for word, the address in the address bar and the HTTP status' +
      (whereTheListIs ? `; ${whereTheListIs}` : '.')
    );
  }
  const where = normalizeLibrary(library);
  const blocks = matches.map((m, index) => [`${index + 1}. ${m.title} [${m.confidence}] (${m.id})`, ...bodyLines(m, where)].join('\n'));
  return blocks.join('\n\n').trimEnd();
}
