import { createHash } from 'node:crypto';
import { escapeHtml } from './denied-page.js';

/**
 * The page that carries a form-post sign-in answer across to this application's own origin.
 *
 * With `response_mode=form_post` the identity server's page posts the answer to the callback. That
 * is a cross-site POST, and a browser sends no `SameSite=Lax` cookie with one, so the callback
 * cannot find the sign-in it belongs to: the session cookie that leads to it stayed behind. The
 * cookie is not loosened for this. Instead the callback answers that first POST with this page,
 * which posts the same values again. The second POST comes from this application's own origin, so
 * the cookie rides along and the sign-in completes as usual.
 *
 * Nothing is trusted on the way through. The values are written back as they came, escaped, and
 * every check (`state`, `iss`, nonce, PKCE) is made on the second POST exactly as on a GET. Only
 * the fields a sign-in answer is made of are carried, so the page cannot be used to replay an
 * arbitrary form at the application.
 */

/** The fields of an authorization response, and nothing else of the request. */
export const RELAY_FIELDS = Object.freeze(['code', 'state', 'iss', 'error', 'error_description', 'error_uri', 'session_state']);

/** Marks the second POST, which is never relayed again whatever cookies it carries. */
export const RELAY_MARKER = 'ark_relay';

/** Longer than any value a provider sends. A request with one is not relayed. */
export const RELAY_MAX_VALUE_LENGTH = 4096;

/** The page's one script. The policy below is computed from this same constant. */
export const RELAY_SCRIPT = 'document.forms[0].submit()';

/**
 * Allows that one script by its hash and nothing else: no other script, nothing fetched, no frame,
 * and the form may post only to this origin.
 */
export const RELAY_PAGE_CSP =
  `default-src 'none'; script-src 'sha256-${createHash('sha256').update(RELAY_SCRIPT, 'utf8').digest('base64')}'; ` +
  "style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

const STYLE =
  'body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;' +
  'font:15px/1.55 ui-sans-serif,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;background:#f7f7f8;color:#17171a}' +
  '@media(prefers-color-scheme:dark){body{background:#111114;color:#ececf1}}' +
  '.box{text-align:center}p{margin:0 0 14px}' +
  'button{font:inherit;padding:10px 18px;border-radius:8px;cursor:pointer;border:1px solid currentColor;background:transparent;color:inherit}';

/**
 * Whether a form body may be relayed: none of the fields that would be carried is longer than a
 * provider ever sends.
 */
export function canRelay(form) {
  return RELAY_FIELDS.every((name) => typeof form[name] !== 'string' || form[name].length <= RELAY_MAX_VALUE_LENGTH);
}

/**
 * @param {string} action the callback's own path. A path, never an address with a host: the form
 *   must post to this origin, and a Host header is not a thing to build an address from.
 * @param {Record<string, string>} form the body of the first POST
 */
export function renderRelayPage(action, form) {
  const inputs = RELAY_FIELDS.filter((name) => typeof form[name] === 'string')
    .map((name) => `<input type="hidden" name="${name}" value="${escapeHtml(form[name])}">`)
    .join('');

  return [
    '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    '<meta name="robots" content="noindex, nofollow">',
    `<title>Signing you in…</title><style>${STYLE}</style></head>`,
    '<body><main class="box"><p>Signing you in…</p>',
    `<form method="post" action="${escapeHtml(action)}">`,
    inputs,
    `<input type="hidden" name="${RELAY_MARKER}" value="1">`,
    // Always visible, not inside <noscript>: an application's own stricter policy may stop the
    // script while scripting is on, and the page must still have a way forward.
    '<button type="submit">Continue</button></form></main>',
    `<script>${RELAY_SCRIPT}</script>`,
    '</body></html>'
  ].join('');
}
