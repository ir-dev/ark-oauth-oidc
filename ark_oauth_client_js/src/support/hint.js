/**
 * The hint on the client's own failures: when a sign-in callback or discovery fails with something
 * the support lexicon knows for certain, the error says so.
 *
 *   ark-support: <id>: <title>.            one line, console.warn
 *   error.support                          the match: cause, how to confirm it, the fix
 *
 * Only a `high` match is reported. A guess printed beside an error sends people the wrong way, and
 * the error itself (its type, its message, where it goes) is never changed by any of this.
 *
 * The lexicon is loaded here with a dynamic import, and nowhere else in the client. It is text,
 * larger than the rest of the client together, and wanted only once something has already gone
 * wrong, so a bundler gives it a chunk of its own that a working sign-in never downloads. The price
 * is that the failure waits for that chunk: for no longer than LOAD_TIMEOUT_MS, and if it does not
 * arrive the error goes on without a hint.
 */

const LIBRARY = 'browser';
const LOAD_TIMEOUT_MS = 2000;

/** One diagnosis per error object, however many callers see it fail. */
const seen = new WeakMap();

const loadSupport = () => import(/* webpackChunkName: "ark-support" */ './index.js');

function warnOnConsole(line) {
  if (typeof console !== 'undefined' && typeof console.warn === 'function') console.warn(line);
}

/** Resolves with the module, or with null when it fails to load or takes too long. Never rejects. */
function within(load, timeoutMs) {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(null), timeoutMs);
    // In Node (an app's unit tests, SSR) a pending timer must not hold the process open.
    if (typeof timer?.unref === 'function') timer.unref();
    const done = (value) => {
      clearTimeout(timer);
      resolve(value);
    };
    Promise.resolve()
      .then(load)
      .then(done, () => done(null));
  });
}

async function hint(error, { load, warn, timeoutMs }) {
  const support = await within(load, timeoutMs);
  if (!support) return;

  // The status only when a response carried one: an error that came back in a redirect has 0.
  const status = Number.isInteger(error.status) && error.status > 0 ? error.status : null;
  const [match] = support.diagnose(String(error.message ?? ''), { status, library: LIBRARY, max: 1 }).matches;
  if (!match || match.confidence !== 'high') return;

  try {
    error.support = match;
  } catch {
    // An error object that cannot take a property (frozen, or not one of ours) still gets its line.
  }
  warn(`ark-support: ${match.id}: ${match.title}.`);
}

/**
 * Looks `error` up in the support lexicon and, for a confident match, logs one line and sets
 * `error.support`. Resolves with the same error, so a caller writes `throw await attachSupport(e)`.
 *
 * Never rejects and never throws: a failure in here (the chunk did not load, the error object is
 * frozen, the console is missing) must not replace the failure being reported.
 *
 * @param {unknown} error
 * @param {{ load?: () => Promise<object>, warn?: (line: string) => void, timeoutMs?: number }} [options] for tests
 */
export function attachSupport(error, { load = loadSupport, warn = warnOnConsole, timeoutMs = LOAD_TIMEOUT_MS } = {}) {
  if (error === null || typeof error !== 'object') return Promise.resolve(error);
  let work = seen.get(error);
  if (!work) {
    work = hint(error, { load, warn, timeoutMs }).then(
      () => error,
      () => error
    );
    seen.set(error, work);
  }
  return work;
}
