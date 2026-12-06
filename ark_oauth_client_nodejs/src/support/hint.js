import { LIBRARY, diagnose } from './index.js';

/**
 * The hint this library gives where it already reports a failure: the sign-in callback and
 * discovery.
 *
 * The failure's own text is run through the support lexicon, and when it fits a known issue
 * beyond doubt (a `high` match) two things happen: one line goes to the log naming the issue, and
 * the match is left on the error as `support`, for an error page or an `onError` handler to show.
 * Nothing else about the failure changes: not its type, its message, its status or where the
 * browser is sent, because applications and their tests match on those.
 *
 * A hint that fails must never be the failure that is reported, so everything here is caught.
 */

/** The same issue is named in the log at most this often. */
const REPEAT_AFTER_MS = 60_000;

/** Errors already looked at: one that passes through two layers is diagnosed and logged once. */
const seen = new WeakSet();
/** Per logger, when each skill was last named. */
const lastLogged = new WeakMap();

/** The one line the log gets. */
export const hintLine = (match) => `ark-support: ${match.id}: ${match.title}. Run: ark-doctor --skill ${match.id}`;

/**
 * Whether `id` may be named through `logger` now. The callback is open to anybody, and a provider
 * error is text the caller chose, so without this a stranger could write a line to the log with
 * every request.
 */
function due(logger, id, now) {
  let times = lastLogged.get(logger);
  if (!times) {
    times = new Map();
    lastLogged.set(logger, times);
  }
  const last = times.get(id);
  if (last !== undefined && now - last < REPEAT_AFTER_MS) return false;
  times.set(id, now);
  return true;
}

/**
 * Looks `error` up in the lexicon and leaves the answer on it as `support`: the match when it is a
 * `high` one, otherwise null. Returns that value. Never throws.
 *
 * @param {unknown} error
 * @param {{ logger?: { warn(line: string): void } | null, status?: number|null, diagnose?: typeof diagnose, now?: number }} [options]
 */
export function supportHint(error, { logger = null, status = null, diagnose: lookUp = diagnose, now = Date.now() } = {}) {
  try {
    if (error === null || typeof error !== 'object') return null;
    if (seen.has(error)) return error.support ?? null;
    seen.add(error);

    const text = `${error.name ?? 'Error'}: ${error.message ?? ''}`;
    // The HTTP status an endpoint answered with, where the error carries one (0 means none did).
    const known = status ?? (Number.isInteger(error.status) && error.status > 0 ? error.status : null);
    const top = lookUp(text, { status: known, library: LIBRARY, max: 1 }).matches[0] ?? null;
    const match = top?.confidence === 'high' ? top : null;

    error.support = match;
    if (match && logger && typeof logger.warn === 'function' && due(logger, match.id, now)) logger.warn(hintLine(match));
    return match;
  } catch {
    return null;
  }
}
