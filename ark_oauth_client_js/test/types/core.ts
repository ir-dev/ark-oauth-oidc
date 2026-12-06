// Compiled by `npm run typecheck`, never run: proves the declarations describe the documented usage.
import {
  ArkBrowserClient,
  ArkOAuthError,
  ArkPopupError,
  createArkClient,
  type ArkSnapshot,
  type SetupReport
} from 'ark-oauth-client-js';

const ark = new ArkBrowserClient({
  authority: 'https://idp.example.com/my_idp',
  clientId: 'my-spa',
  apiOrigins: ['https://api.example.com'],
  storage: 'local',
  accountSwitch: { requireArkClaims: true, requiredClaims: ['billing.admin'] }
});
createArkClient({ authServerUrl: 'https://idp.example.com', tenantId: 't', clientId: 'x' });

const off: () => void = ark.subscribe((s: ArkSnapshot) => {
  if (s.isAuthenticated) console.log(s.user?.email, s.arkClaims.includes('billing.admin'));
  if (s.status === 'denied') console.log(s.denial?.email);
});
off();
ark.on('sessionExpired', (e) => console.log(e.reason));
ark.on('accessDenied', (d) => console.log(d.reason));

async function flow() {
  const state = await ark.init({ onRedirectCallback: (to) => history.replaceState(null, '', to) });
  if (!state.isAuthenticated) await ark.signinRedirect({ returnTo: '/orders', prompt: 'login' });
  try {
    const r = await ark.signinPopup();
    console.log(r.denied, r.user?.sub);
  } catch (e) {
    if (e instanceof ArkPopupError && e.reason === 'blocked') await ark.signinRedirect();
    if (e instanceof ArkOAuthError) console.log(e.error, e.errorDescription);
  }
  const token: string | null = await ark.getAccessToken();
  const res: Response = await ark.fetch('/api/orders', { method: 'POST', body: '{}' });
  const report: SetupReport = await ark.checkSetup();
  console.log(token, res.status, report.problems.length, ark.hasArkClaims('a', ['b']));
  await ark.signoutRedirect({ returnTo: '/' });
  const svelteLike = ark.state.subscribe((s) => s.status);
  svelteLike();
}
void flow;

// The response mode: unset (the provider decides), or one of the two a browser can read.
new ArkBrowserClient({ authority: 'https://idp.example.com/my_idp', clientId: 'my-spa', responseMode: 'fragment' });
new ArkBrowserClient({ authority: 'https://idp.example.com/my_idp', clientId: 'my-spa', responseMode: null });
// @ts-expect-error form_post needs a server
new ArkBrowserClient({ authority: 'https://idp.example.com/my_idp', clientId: 'my-spa', responseMode: 'form_post' });
const mode: 'query' | 'fragment' | null = ark.config.responseMode;
void mode;

// Ark Support, from the package root and from its own entry point.
import { diagnose, formatReport, skills, skill, lexiconVersion, LEXICON_VERSION, ArkError, type ArkSupportReport } from 'ark-oauth-client-js';
import { diagnose as diagnoseFromSubpath, type ArkSupportMatch, type ArkSupportSkill } from 'ark-oauth-client-js/support';

const report: ArkSupportReport = diagnose('/signin-oidc?code=…&state=…&iss=https%3A%2F%2Fidp.example.com%2Fmy_idp', { status: 403, library: 'browser' });
const samePositional: ArkSupportReport = diagnoseFromSubpath('403 Forbidden', 403, 'browser', 3);
const first: ArkSupportMatch | undefined = report.matches[0];
if (first?.confidence === 'high') console.log(first.id, first.looks_like, first.fix[0]?.settings?.browser, first.probe);
console.log(formatReport(report, 'browser'), formatReport(samePositional), formatReport(report, { library: 'node' }));
const all: readonly ArkSupportSkill[] = skills();
const one: ArkSupportSkill | null = skill(all[0]?.id ?? '');
const version: { version: number; updated: string } = lexiconVersion();
console.log(one?.signals[0]?.weight, version.updated, LEXICON_VERSION + 1);

function onFailure(e: unknown) {
  if (e instanceof ArkError && e.support) console.log(e.support.id, e.support.cause, e.support.fix.map((f) => f.do));
}
void onFailure;
