import { VERSION } from '../version.js';

/**
 * The automated check for a firewall that refuses the sign-in callback.
 *
 * Every answer to a sign-in carries `iss`, the identity server's own address (RFC 9207). A web
 * application firewall that takes a link to another host in a query string for remote file
 * inclusion (ModSecurity "Off-Domain Reference/Link", OWASP CRS 931130) answers the callback with
 * its own 403 before the application runs, so the application has nothing in its log to go on.
 *
 * The probe asks the callback twice, once with the issuer as a link and once with the same text
 * without its scheme, and compares the two answers. Neither request carries a code or a state, so
 * nothing is signed in and nothing is redeemed: the application answers both with its ordinary
 * refusal, and only something in front of it tells them apart.
 */

/** The probe's id, as a skill's `probe` field names it. */
export const CALLBACK_PROBE = 'callback-query-url';
/** The skill a blocked probe settles. */
export const CALLBACK_PROBE_SKILL = 'callback-403-firewall-iss';

const TIMEOUT_MS = 10_000;
/** What a firewall answers with when it refuses a request. */
const REFUSALS = [403, 406];

function webUrl(value, what) {
  let url;
  try {
    url = new URL(String(value ?? ''));
  } catch {
    throw new TypeError(`${what} must be an absolute http or https URL, but is '${value ?? ''}'.`);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new TypeError(`${what} must be an http or https URL, but is '${value}'.`);
  }
  return url;
}

/**
 * Asks `redirectUri` with a query string that links to `issuer`, and with one that does not.
 *
 * Resolves to `{ probe, blocked, with_link, without_link, skill, note }`. `blocked` is true when
 * the link was refused (403 or 406) and the same request without it was not; false when the link
 * was not refused; null when the two answers do not settle it, or a request failed. Throws a
 * TypeError when either address is not an http or https URL: the probe never asks anything else.
 *
 * @param {string} redirectUri the application's sign-in callback, as registered
 * @param {string} issuer the identity server's issuer, `{BaseUrl}/{TenantId}`
 * @param {{ fetch?: typeof fetch, timeoutMs?: number }} [options]
 */
export async function probeCallback(redirectUri, issuer, { fetch: fetchImpl = globalThis.fetch, timeoutMs = TIMEOUT_MS } = {}) {
  const target = webUrl(redirectUri, 'the redirect URI');
  const issuerUrl = webUrl(issuer, 'the issuer');
  // Sent as it was given, because that is what the identity server sends. Only an address written
  // without its two slashes is taken in the form the URL parser gives it.
  const given = String(issuer).trim();
  const link = given.includes('://') ? given : issuerUrl.href;
  // A fragment never leaves the browser, so it is no part of what a firewall sees.
  target.hash = '';
  const base = target.toString();
  const separator = target.search ? '&' : '?';
  const withoutScheme = link.slice(link.indexOf('://') + 3);

  const ask = async (iss) => {
    try {
      const response = await fetchImpl(`${base}${separator}ark_probe=1&iss=${encodeURIComponent(iss)}`, {
        method: 'GET',
        // The answer itself is what is being measured: a redirect followed would report the page
        // it leads to, on whatever host that is.
        redirect: 'manual',
        headers: { 'User-Agent': `ark-doctor/${VERSION}`, Accept: '*/*' },
        signal: AbortSignal.timeout(timeoutMs)
      });
      // The body is of no interest, and left unread it would hold the connection open.
      await response.body?.cancel?.().catch(() => {});
      return { status: response.status, failure: null };
    } catch (cause) {
      const timedOut = cause?.name === 'TimeoutError' || cause?.cause?.name === 'TimeoutError';
      return { status: null, failure: timedOut ? `no answer within ${timeoutMs} ms` : String(cause?.cause?.message ?? cause?.message ?? cause) };
    }
  };

  const a = await ask(link);
  const b = await ask(withoutScheme);

  const result = { probe: CALLBACK_PROBE, blocked: null, with_link: a.status, without_link: b.status, skill: null, note: '' };

  if (a.status === null || b.status === null) {
    const failed = a.status === null ? a : b;
    result.note = `Inconclusive: the request ${a.status === null ? 'with' : 'without'} the link got no answer (${failed.failure}).`;
  } else if (!REFUSALS.includes(a.status)) {
    result.blocked = false;
    result.note = `Not blocked: a query string that links to the identity server was answered with ${a.status}, which is not a firewall's refusal.`;
  } else if (b.status !== a.status) {
    result.blocked = true;
    result.skill = CALLBACK_PROBE_SKILL;
    result.note =
      `Blocked: the callback answers ${a.status} when the query string links to the identity server and ${b.status} when it does not. ` +
      'Something in front of the application refuses the link, and every sign-in answer carries one (iss).';
  } else {
    result.note =
      `Inconclusive: the callback answers ${a.status} with the link and without it, so the link is not what is refused. ` +
      'Look at what the application or its host does with any request to this address.';
  }
  return result;
}
