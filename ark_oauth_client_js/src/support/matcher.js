/**
 * Ark Support: the matcher over the lexicon of known issues.
 *
 * Paste what was seen (an error message, a URL from the address bar, a log line) and get the known
 * issues it fits, each with its cause, a way to confirm it and the fix. The rules are those of
 * `agents/agent-002-support/MATCHING.md` in the repository, and the server and every client library
 * follow them exactly, so the same text gives the same answer in every language. That is why there
 * is no regular expression here, no locale, no clock and no network: only substring tests.
 *
 * The functions in this file take the lexicon as an argument, so a test can hand them a small one.
 * `./index.js` binds them to the lexicon the package ships.
 */

const DEFAULT_WEIGHT = 5;
const DEFAULT_MAX = 5;

const isHexDigit = (c) => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
const isDigit = (c) => c !== undefined && c >= '0' && c <= '9';

/**
 * `text` with every `%XX` below 0x80 replaced by that ASCII character. Anything else stays as it
 * is: a malformed escape, a byte of a multi-byte sequence, and `+`, which is a space only in a
 * form body and a plus everywhere else.
 */
export function decodePercent(text) {
  let decoded = '';
  for (let i = 0; i < text.length; i++) {
    if (text[i] === '%' && i + 2 < text.length && isHexDigit(text[i + 1]) && isHexDigit(text[i + 2])) {
      const value = parseInt(text.slice(i + 1, i + 3), 16);
      if (value < 0x80) {
        decoded += String.fromCharCode(value);
        i += 2;
        continue;
      }
    }
    decoded += text[i];
  }
  return decoded;
}

/**
 * What the terms are looked for in: the text, a newline, the text decoded, all lower-cased. Both
 * forms are kept because a term may be written either way (`iss=http` matches the decoded
 * callback URL, `%2F` would match the raw one).
 */
export function haystack(text) {
  const raw = String(text ?? '');
  return `${raw}\n${decodePercent(raw)}`.toLowerCase();
}

const occurs = (hay, term) => hay.includes(String(term).toLowerCase());

/** True when `digits` appears with no digit directly before or after it: 403, not 14031. */
function standaloneNumber(hay, digits) {
  for (let at = hay.indexOf(digits); at >= 0; at = hay.indexOf(digits, at + 1)) {
    if (!isDigit(hay[at - 1]) && !isDigit(hay[at + digits.length])) return true;
  }
  return false;
}

const filled = (list) => Array.isArray(list) && list.length > 0;

function signalMatches(signal, hay, status) {
  const hasAll = filled(signal.all);
  const hasAny = filled(signal.any);
  const wanted = signal.status ?? null;
  if (!hasAll && !hasAny && wanted === null) return false;

  if (hasAll && !signal.all.every((term) => occurs(hay, term))) return false;
  if (hasAny && !signal.any.some((term) => occurs(hay, term))) return false;
  if (filled(signal.none) && signal.none.some((term) => occurs(hay, term))) return false;
  if (wanted !== null) {
    // A status the caller knows is compared as a number. One that is only somewhere in the text
    // has to stand alone there.
    if (status !== null) return status === wanted;
    return standaloneNumber(hay, String(wanted));
  }
  return true;
}

/** An HTTP status as an integer, or null: a form field hands over '403', or '' for "not known". */
function asStatus(value) {
  if (value === null || value === undefined) return null;
  const number = typeof value === 'string' ? (value.trim() === '' ? NaN : Number(value)) : value;
  return Number.isInteger(number) ? number : null;
}

/** A library name as the lexicon spells it, or null when none was named. */
function asLibrary(value) {
  const name = String(value ?? '').trim().toLowerCase();
  return name === '' ? null : name;
}

const confidenceOf = (score) => (score >= 8 ? 'high' : score >= 5 ? 'medium' : 'low');

/**
 * Matches an observation against `lexicon` and returns the report of MATCHING.md. The field names
 * are snake_case on purpose: the report is JSON that people and agents pass between tools written
 * in different languages.
 *
 * @param {{ version: number, skills: object[] }} lexicon
 * @param {string} text
 * @param {{ status?: number|null, library?: string|null, max?: number }} [options]
 */
export function diagnoseWith(lexicon, text, { status = null, library = null, max = DEFAULT_MAX } = {}) {
  const hay = haystack(text);
  const code = asStatus(status);
  const where = asLibrary(library);
  const limit = Number.isFinite(max) ? Math.max(0, Math.floor(max)) : DEFAULT_MAX;

  const found = [];
  for (const skill of lexicon.skills ?? []) {
    const libraries = skill.libraries ?? [];
    if (where !== null && !libraries.includes('*') && !libraries.includes(where)) continue;

    let best = 0;
    let count = 0;
    for (const signal of skill.signals ?? []) {
      if (!signalMatches(signal, hay, code)) continue;
      count++;
      best = Math.max(best, signal.weight ?? DEFAULT_WEIGHT);
    }
    if (count > 0) found.push({ score: best + Math.min(3, count - 1), skill });
  }

  // Ordinal order, which is what comparing two JavaScript strings with < does.
  found.sort((a, b) => b.score - a.score || (a.skill.id < b.skill.id ? -1 : a.skill.id > b.skill.id ? 1 : 0));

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

/**
 * A report as text for a person. With a library named, each fix shows that library's setting (and
 * the identity server's, which is the other half of most fixes); otherwise every library's.
 *
 * @param {{ matches: object[] }} report
 * @param {string|null} [library]
 */
export function formatReport(report, library = null) {
  const matches = report?.matches ?? [];
  if (matches.length === 0) {
    return (
      'No known issue matched. Add what the page or the log said word for word, the address in the address bar and the ' +
      'HTTP status; skills() lists everything that is known.'
    );
  }

  const where = asLibrary(library);
  const lines = [];
  matches.forEach((match, index) => {
    if (index > 0) lines.push('');
    lines.push(`${index + 1}. ${match.title} [${match.confidence}] (${match.id})`);
    lines.push(`   Looks like: ${match.looks_like}`);
    lines.push(`   Cause: ${match.cause}`);
    for (const step of match.confirm ?? []) {
      lines.push(`   Confirm: ${step.do}${step.run ? ` Run: ${step.run}` : ''}${step.expect ? ` Expect: ${step.expect}` : ''}`);
    }
    for (const fix of match.fix ?? []) {
      lines.push(`   Fix (${fix.who}): ${fix.do}`);
      for (const name of Object.keys(fix.settings ?? {}).sort()) {
        if (where === null || name === where || name === 'server') lines.push(`      ${name}: ${fix.settings[name]}`);
      }
    }
    for (const avoid of match.avoid ?? []) lines.push(`   Avoid: ${avoid}`);
    if (match.docs?.length) lines.push(`   Docs: ${match.docs.join(', ')}`);
  });
  return lines.join('\n').trimEnd();
}
