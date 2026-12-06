import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { ArkOAuthClient } from '../src/client.js';
import { arkExpress } from '../src/express.js';
import { ArkAuthConfig } from '../src/app-config.js';
import { normalizeConfig } from '../src/config.js';
import { MemorySessionStore } from '../src/session.js';
import { RELAY_FIELDS, RELAY_PAGE_CSP, RELAY_SCRIPT } from '../src/relay-page.js';
import { diagnose } from '../src/support/index.js';
import { StubIdp } from './stub-idp.js';
import { Browser, app, formOf, route, serve } from './harness.js';

/**
 * How the sign-in answer comes back: in the query string, or in a form post.
 *
 * The provider's operator may choose per client, so the library names no mode unless the
 * application asked for one, and the callback takes the answer either way. A form post is a
 * cross-site POST, which a browser sends without the SameSite=Lax session cookie; the callback
 * answers that one with a page that posts the same values again from this origin.
 */

let idp;

before(async () => {
  idp = await new StubIdp().listen();
});
after(async () => {
  await idp.close();
});

const SECRET = 'a-test-secret-of-sufficient-length';

/** An application on the middleware, with its own client registered at the stub. */
async function startApp({ registered = null, clientOptions = {}, authOptions = {}, before: mountedFirst = [] } = {}) {
  const holder = {};
  const server = app(
    ...mountedFirst,
    (req, res, next) => holder.auth(req, res, next),
    route('/', (req, res) => {
      res.setHeader('Content-Type', 'text/plain');
      res.end(req.ark.isAuthenticated ? `signed in as ${req.ark.user.email}` : 'anonymous');
    })
  );
  const origin = await serve(server);
  const clientId = `app-${origin.split(':').pop()}`;
  idp.clients[clientId] = {
    secret: null,
    method: 'none',
    redirectUris: [`${origin}/signin-oidc`],
    postLogoutRedirectUris: [`${origin}/`],
    grants: ['authorization_code', 'refresh_token'],
    ...(registered ? { responseMode: registered } : {})
  };
  const client = new ArkOAuthClient({ authority: idp.issuer, clientId, redirectUri: `${origin}/signin-oidc`, logger: null, ...clientOptions });
  holder.auth = arkExpress({ client, secret: SECRET, store: new MemorySessionStore({ sweepIntervalMs: 0 }), cookie: { secure: false }, ...authOptions });
  return { origin, client, clientId, callback: `${origin}/signin-oidc`, close: () => new Promise((resolve) => server.close(resolve)) };
}

/** Starts a sign-in and stops at the provider's answer, which the test then delivers itself. */
async function beginSignIn(web, browser) {
  const start = await browser.go(`${web.origin}/login`, { follow: false });
  const atProvider = await fetch(start.location, { redirect: 'manual' });
  const location = atProvider.headers.get('location');
  const page = location ? null : await atProvider.text();
  const answer = location ? Object.fromEntries(new URL(location).searchParams) : formOf(page).fields;
  return { answer, location, page, request: idp.authorizeRequests.at(-1) };
}

const postForm = (url, form, headers = {}) =>
  fetch(url, { method: 'POST', redirect: 'manual', body: new URLSearchParams(form), headers: { 'sec-fetch-site': 'cross-site', ...headers } });

describe('the response mode that is asked for', () => {
  test('unset is the default, and no response_mode is sent', async () => {
    assert.equal(normalizeConfig({ authority: idp.issuer, clientId: 'web-app' }).responseMode, null);
    assert.equal(normalizeConfig({ authority: idp.issuer, clientId: 'web-app', responseMode: '' }).responseMode, null);
    assert.equal(normalizeConfig({ authority: idp.issuer, clientId: 'web-app', responseMode: null }).responseMode, null);

    const client = new ArkOAuthClient({ authority: idp.issuer, clientId: 'web-app', redirectUri: 'http://127.0.0.1:1/signin-oidc' });
    const { url } = await client.createAuthorizationUrl();
    assert.equal(new URL(url).searchParams.has('response_mode'), false);
  });

  test('an explicit mode is sent exactly as given', async () => {
    for (const responseMode of ['query', 'fragment', 'form_post']) {
      const client = new ArkOAuthClient({ authority: idp.issuer, clientId: 'web-app', redirectUri: 'http://127.0.0.1:1/signin-oidc', responseMode });
      const { url } = await client.createAuthorizationUrl();
      assert.equal(new URL(url).searchParams.get('response_mode'), responseMode);
    }
    // And for one request only, over a configuration that names none.
    const client = new ArkOAuthClient({ authority: idp.issuer, clientId: 'web-app', redirectUri: 'http://127.0.0.1:1/signin-oidc' });
    const { url } = await client.createAuthorizationUrl({ responseMode: 'form_post' });
    assert.equal(new URL(url).searchParams.get('response_mode'), 'form_post');
  });

  test('a pushed request leaves it out as well', async () => {
    const unset = new ArkOAuthClient({ authority: idp.issuer, clientId: 'confidential-app', clientSecret: 'top-secret', redirectUri: 'http://127.0.0.1:1/cb', usePar: true });
    const pushedUnset = await unset.createAuthorizationUrl();
    assert.equal('response_mode' in idp.parRequests.get(new URL(pushedUnset.url).searchParams.get('request_uri')), false);

    const set = new ArkOAuthClient({ authority: idp.issuer, clientId: 'confidential-app', clientSecret: 'top-secret', redirectUri: 'http://127.0.0.1:1/cb', usePar: true, responseMode: 'form_post' });
    const pushedSet = await set.createAuthorizationUrl();
    assert.equal(idp.parRequests.get(new URL(pushedSet.url).searchParams.get('request_uri')).response_mode, 'form_post');
  });

  test('the middleware sends none by default and the one it was given otherwise', async () => {
    const plain = await startApp();
    const asked = await startApp({ clientOptions: { responseMode: 'query' } });
    try {
      assert.equal('response_mode' in (await beginSignIn(plain, new Browser())).request, false);
      assert.equal((await beginSignIn(asked, new Browser())).request.response_mode, 'query');
    } finally {
      await plain.close();
      await asked.close();
    }
  });

  test('the .NET section\'s ResponseMode is read from appsettings', () => {
    assert.equal(ArkAuthConfig.fromMapping({ ark_oauth_client: { ClientId: 'a', ResponseMode: 'form_post' } }).responseMode, 'form_post');
    assert.equal('responseMode' in ArkAuthConfig.fromMapping({ ark_oauth_client: { ClientId: 'a', ResponseMode: '' } }), false);
  });

  test('the setup report shows the mode, and a problem only for one that was set', async () => {
    const unset = await new ArkOAuthClient({ authority: idp.issuer, clientId: 'web-app', redirectUri: 'http://127.0.0.1:1/cb' }).checkSetup();
    assert.equal(unset.responseMode, 'provider decides');
    assert.deepEqual(unset.problems, []);

    const set = await new ArkOAuthClient({ authority: idp.issuer, clientId: 'web-app', redirectUri: 'http://127.0.0.1:1/cb', responseMode: 'form_post' }).checkSetup();
    assert.equal(set.responseMode, 'form_post');
    assert.deepEqual(set.problems, []);

    // A provider that lists fewer modes than this application asks for.
    const narrow = (input, init) =>
      fetch(input, init).then(async (response) => {
        if (!String(input).includes('openid-configuration')) return response;
        const metadata = await response.json();
        return new Response(JSON.stringify({ ...metadata, response_modes_supported: ['query'] }), { status: 200, headers: { 'content-type': 'application/json' } });
      });
    const refused = await new ArkOAuthClient({ authority: idp.issuer, clientId: 'web-app', redirectUri: 'http://127.0.0.1:1/cb', responseMode: 'form_post', fetch: narrow }).checkSetup();
    assert.ok(refused.problems.some((p) => p.startsWith("The provider does not support response_mode 'form_post'")), refused.problems.join('\n'));
    const untroubled = await new ArkOAuthClient({ authority: idp.issuer, clientId: 'web-app', redirectUri: 'http://127.0.0.1:1/cb', fetch: narrow }).checkSetup();
    assert.deepEqual(untroubled.problems, []);
  });
});

describe('the provider decides', () => {
  test('a client registered for form_post is answered with a form, and the sign-in completes through the relay', async () => {
    const web = await startApp({ registered: 'form_post' });
    const browser = new Browser();
    try {
      const page = await browser.go(`${web.origin}/login`);
      // The provider's own page, posting to the registered redirect URI.
      assert.equal(new URL(page.url).origin, idp.baseUrl);
      const form = formOf(page.body);
      assert.equal(form.action, web.callback);
      assert.deepEqual(Object.keys(form.fields).sort(), ['code', 'iss', 'state']);

      const done = await browser.submitForms(page);
      assert.equal(done.url, `${web.origin}/`);
      assert.equal(done.body, 'signed in as alice@example.com');
      // The last hop: the relay page's own POST is answered with a redirect to the landing page.
      assert.deepEqual(done.trail.map((step) => step.status), [302, 200]);
    } finally {
      await web.close();
    }
  });

  test('naming the registered mode is accepted', async () => {
    const web = await startApp({ registered: 'form_post', clientOptions: { responseMode: 'form_post' } });
    const browser = new Browser();
    try {
      const done = await browser.submitForms(await browser.go(`${web.origin}/login`));
      assert.equal(done.body, 'signed in as alice@example.com');
    } finally {
      await web.close();
    }
  });

  test('naming another mode is refused by the provider, and its description reaches the application', async () => {
    const seen = [];
    const web = await startApp({
      registered: 'form_post',
      clientOptions: { responseMode: 'query' },
      authOptions: {
        onError: (error, req, res) => {
          seen.push(error);
          res.statusCode = 400;
          res.end(`Sign-in failed: ${error.message}`);
        }
      }
    });
    const browser = new Browser();
    try {
      const done = await browser.submitForms(await browser.go(`${web.origin}/login`));
      assert.equal(done.response.status, 400);
      assert.equal(done.body, 'Sign-in failed: invalid_request: this client is registered for response_mode form_post; the request asked for query.');
      assert.equal(seen[0].error, 'invalid_request');
    } finally {
      await web.close();
    }
  });

  test('a provider that registered nothing answers in the query string, as every provider did', async () => {
    const web = await startApp();
    const browser = new Browser();
    try {
      const { location } = await beginSignIn(web, browser);
      assert.ok(location.startsWith(`${web.callback}?code=`));
      const done = await browser.go(location);
      assert.equal(done.body, 'signed in as alice@example.com');
    } finally {
      await web.close();
    }
  });
});

describe('a form post at the callback', () => {
  test('a POST that carries the cookie signs in at once', async () => {
    // What a browser does with a SameSite=None cookie: it arrives on the provider's POST.
    const web = await startApp({ clientOptions: { responseMode: 'form_post' } });
    const browser = new Browser();
    try {
      const { answer } = await beginSignIn(web, browser);
      const done = await browser.post(web.callback, answer, { headers: { 'sec-fetch-site': 'cross-site' } });
      assert.deepEqual(done.trail.map((step) => step.status), [302, 200]);
      assert.equal(done.body, 'signed in as alice@example.com');
    } finally {
      await web.close();
    }
  });

  test('a POST without the cookie gets the relay page', async () => {
    const web = await startApp({ registered: 'form_post' });
    const browser = new Browser();
    try {
      const { answer } = await beginSignIn(web, browser);
      const response = await postForm(web.callback, { ...answer, session_state: 'abc.def' });
      const html = await response.text();

      assert.equal(response.status, 200);
      assert.equal(response.headers.get('content-type'), 'text/html; charset=utf-8');
      assert.equal(response.headers.get('cache-control'), 'no-store');
      assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
      assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(response.headers.get('set-cookie'), null);

      // The policy allows the page's one script by the hash of its exact text, and nothing else.
      const script = /<script>([\s\S]*?)<\/script>/.exec(html)[1];
      assert.equal(script, 'document.forms[0].submit()');
      assert.equal(script, RELAY_SCRIPT);
      const hash = createHash('sha256').update(script).digest('base64');
      assert.equal(
        response.headers.get('content-security-policy'),
        `default-src 'none'; script-src 'sha256-${hash}'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`
      );
      assert.equal(response.headers.get('content-security-policy'), RELAY_PAGE_CSP);
      assert.equal(html.match(/<script/g).length, 1);

      // One form, to the callback's own path, with the answer's fields and the marker.
      assert.equal(html.match(/<form/g).length, 1);
      const form = formOf(html);
      assert.equal(form.action, '/signin-oidc');
      assert.deepEqual(form.fields, { code: answer.code, state: answer.state, iss: answer.iss, session_state: 'abc.def', ark_relay: '1' });
      assert.match(html, /Signing you in…/);
      assert.match(html, /<button type="submit">Continue<\/button>/);
      assert.doesNotMatch(html, /<noscript/);
    } finally {
      await web.close();
    }
  });

  test('the relayed POST, with the cookie and the marker, signs in', async () => {
    const web = await startApp({ registered: 'form_post' });
    const browser = new Browser();
    try {
      const { answer } = await beginSignIn(web, browser);
      const relay = formOf(await (await postForm(web.callback, answer)).text());
      const done = await browser.post(new URL(relay.action, web.origin).toString(), relay.fields);
      assert.deepEqual(done.trail.map((step) => step.status), [302, 200]);
      assert.equal(done.body, 'signed in as alice@example.com');
    } finally {
      await web.close();
    }
  });

  test('the marker without the cookie is the ordinary failure, not another relay', async () => {
    const web = await startApp({ registered: 'form_post' });
    const browser = new Browser();
    try {
      const { answer } = await beginSignIn(web, browser);
      const response = await postForm(web.callback, { ...answer, ark_relay: '1' });
      const body = await response.text();
      assert.equal(response.status, 400);
      assert.match(body, /^Sign-in failed: this sign-in could not be matched to a request from this browser/);
      assert.doesNotMatch(body, /<form/);
    } finally {
      await web.close();
    }
  });

  test('a POST that carries the cookie but no sign-in is the ordinary failure, not a relay', async () => {
    const web = await startApp();
    const browser = new Browser();
    try {
      await beginSignIn(web, browser);
      const done = await browser.post(web.callback, { code: 'x', state: 'not-ours' }, { headers: { 'sec-fetch-site': 'cross-site' } });
      assert.equal(done.response.status, 400);
      assert.match(done.body, /could not be matched/);

      // The cookie's name is enough: one that no longer verifies is still not a reason to relay.
      const response = await postForm(web.callback, { code: 'x', state: 'y' }, { cookie: 'ark_session=forged' });
      assert.equal(response.status, 400);
      assert.match(await response.text(), /could not be matched/);
    } finally {
      await web.close();
    }
  });

  test('only the fields of a sign-in answer are carried, and every value is escaped', async () => {
    const web = await startApp();
    try {
      const hostile = '"><script>alert(1)</script>';
      const response = await postForm(
        web.callback,
        {
          code: hostile,
          state: "a'b&c<d>e",
          iss: idp.issuer,
          error: 'x"y',
          error_description: hostile,
          error_uri: 'https://example.com/?a=1&b=2',
          session_state: 's',
          returnUrl: 'https://example.com/elsewhere',
          action: '/elsewhere',
          access_token: 'not-part-of-a-code-flow',
          id_token: 'nor-this'
        },
        { host: 'evil.example.com', 'x-forwarded-host': 'evil.example.com', 'x-forwarded-proto': 'https' }
      );
      const html = await response.text();
      assert.equal(response.status, 200);

      assert.doesNotMatch(html, /<script>alert/);
      assert.doesNotMatch(html, /"><script/);
      assert.match(html, /name="code" value="&quot;&gt;&lt;script&gt;alert\(1\)&lt;\/script&gt;"/);
      assert.match(html, /name="state" value="a&#39;b&amp;c&lt;d&gt;e"/);
      for (const absent of ['returnUrl', 'elsewhere', 'access_token', 'id_token', 'not-part-of-a-code-flow', 'evil.example.com']) {
        assert.equal(html.includes(absent), false, `${absent} must not be on the page`);
      }

      const form = formOf(html);
      assert.equal(form.action, '/signin-oidc');
      assert.deepEqual(Object.keys(form.fields).sort(), [...RELAY_FIELDS, 'ark_relay'].sort());
      assert.equal(form.fields.code, hostile);
      assert.equal(form.fields.error_description, hostile);
      assert.equal(html.match(/<script/g).length, 1);
    } finally {
      await web.close();
    }
  });

  test('a value longer than any provider sends is not relayed', async () => {
    const web = await startApp();
    try {
      const response = await postForm(web.callback, { code: 'c'.repeat(5000), state: 's' });
      const body = await response.text();
      assert.equal(response.status, 400);
      assert.match(body, /could not be matched/);
      assert.doesNotMatch(body, /<form/);

      // 4096 is still relayed: the limit is on what is longer.
      const atLimit = await postForm(web.callback, { code: 'c'.repeat(4096), state: 's' });
      assert.equal(atLimit.status, 200);
      assert.equal(formOf(await atLimit.text()).fields.code.length, 4096);
    } finally {
      await web.close();
    }
  });

  test('an error answer by POST is reported as the same error a GET gives', async () => {
    const web = await startApp();
    try {
      const outcome = async (deliver) => {
        const browser = new Browser();
        const { answer } = await beginSignIn(web, browser);
        const result = await deliver(browser, { error: 'login_required', error_description: 'the user is not signed in.', state: answer.state, iss: answer.iss });
        return { status: result.response.status, body: result.body };
      };

      const byGet = await outcome((browser, params) => browser.go(`${web.callback}?${new URLSearchParams(params)}`));
      const byPost = await outcome((browser, params) => browser.post(web.callback, params, { headers: { 'sec-fetch-site': 'cross-site' } }));
      const byRelay = await outcome(async (browser, params) => {
        const relay = formOf(await (await postForm(web.callback, params)).text());
        assert.equal(relay.fields.error, 'login_required');
        return browser.post(new URL(relay.action, web.origin).toString(), relay.fields);
      });

      assert.deepEqual(byGet, { status: 400, body: 'Sign-in failed: login_required: the user is not signed in.' });
      assert.deepEqual(byPost, byGet);
      assert.deepEqual(byRelay, byGet);
    } finally {
      await web.close();
    }
  });

  test('the checks made on a GET are made on a relayed POST', async () => {
    const web = await startApp({ registered: 'form_post' });
    try {
      const attempt = async (change) => {
        const browser = new Browser();
        const { answer } = await beginSignIn(web, browser);
        const relay = formOf(await (await postForm(web.callback, change(answer))).text());
        return browser.post(new URL(relay.action, web.origin).toString(), relay.fields);
      };

      const wrongIssuer = await attempt((answer) => ({ ...answer, iss: 'https://elsewhere.example.com/t' }));
      assert.equal(wrongIssuer.response.status, 400);
      assert.match(wrongIssuer.body, /came from 'https:\/\/elsewhere\.example\.com\/t'/);

      const wrongState = await attempt((answer) => ({ ...answer, state: 'somebody-elses' }));
      assert.equal(wrongState.response.status, 400);
      assert.match(wrongState.body, /could not be matched/);

      const wrongCode = await attempt((answer) => ({ ...answer, code: 'code_never-issued' }));
      assert.equal(wrongCode.response.status, 400);
      assert.match(wrongCode.body, /invalid_grant/);
    } finally {
      await web.close();
    }
  });

  test('a body parser that left an empty object behind does not hide the form', async () => {
    // What express.json() does in Express 4 to a request it does not parse.
    const leavesEmptyBody = (req, res, next) => {
      req.body = {};
      next();
    };
    const web = await startApp({ registered: 'form_post', before: [leavesEmptyBody] });
    const browser = new Browser();
    try {
      const done = await browser.submitForms(await browser.go(`${web.origin}/login`));
      assert.equal(done.body, 'signed in as alice@example.com');
    } finally {
      await web.close();
    }
  });

  test('a body a parser already read is used as it is', async () => {
    // What express.urlencoded() leaves: the fields on req.body, the stream read, and its mark.
    const parsesForms = async (req, res, next) => {
      if (req.method !== 'POST') return next();
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      req.body = Object.fromEntries(new URLSearchParams(Buffer.concat(chunks).toString('utf8')));
      req._body = true;
      next();
    };
    const web = await startApp({ registered: 'form_post', before: [parsesForms] });
    const browser = new Browser();
    try {
      const done = await browser.submitForms(await browser.go(`${web.origin}/login`));
      assert.equal(done.body, 'signed in as alice@example.com');
    } finally {
      await web.close();
    }
  });

  test('the relay posts to the path of the configured redirect URI, never to a host from the request', async () => {
    const built = app((req, res, next) => built.auth(req, res, next));
    const origin = await serve(built);
    // Behind a proxy that strips /portal: the browser's address for the callback is the redirect URI's.
    built.auth = arkExpress({
      authority: idp.issuer,
      clientId: 'web-app',
      redirectUri: 'https://app.example.com/portal/signin-oidc',
      callbackPath: '/signin-oidc',
      secret: SECRET,
      logger: null
    });
    try {
      const response = await postForm(`${origin}/signin-oidc`, { code: 'c', state: 's' }, { 'x-forwarded-host': 'evil.example.com', 'x-forwarded-proto': 'https' });
      assert.equal(formOf(await response.text()).action, '/portal/signin-oidc');
    } finally {
      await new Promise((resolve) => built.close(resolve));
    }
  });
});

describe('the hint on a failed callback', () => {
  test('a failure the lexicon is sure of is named in the log and left on the error; the answer is unchanged', async () => {
    const lines = [];
    const seen = [];
    const web = await startApp({
      registered: 'form_post',
      clientOptions: { responseMode: 'query', logger: { warn: (line) => lines.push(line) } },
      authOptions: {
        onError: (error, req, res) => {
          seen.push(error);
          res.statusCode = 400;
          res.end(`Sign-in failed: ${error.message}`);
        }
      }
    });
    try {
      const run = async () => {
        const browser = new Browser();
        return browser.submitForms(await browser.go(`${web.origin}/login`));
      };
      const done = await run();
      assert.equal(done.body, 'Sign-in failed: invalid_request: this client is registered for response_mode form_post; the request asked for query.');

      // Whatever the lexicon in this build says about that text is what the error carries.
      const error = seen[0];
      const top = diagnose(`${error.name}: ${error.message}`, { library: 'node' }).matches[0] ?? null;
      const expected = top?.confidence === 'high' ? top : null;
      assert.deepEqual(error.support, expected);
      assert.deepEqual(lines, expected ? [`ark-support: ${expected.id}: ${expected.title}. Run: ark-doctor --skill ${expected.id}`] : []);

      // The same failure again within the minute is on the error, and not in the log twice.
      await run();
      assert.deepEqual(seen[1].support, expected);
      assert.equal(lines.length, expected ? 1 : 0);
    } finally {
      await web.close();
    }
  });

  test('a failure the lexicon does not know carries null, and nothing is logged', async () => {
    const lines = [];
    const seen = [];
    const web = await startApp({
      clientOptions: { logger: { warn: (line) => lines.push(line) } },
      authOptions: {
        onError: (error, req, res) => {
          seen.push(error);
          res.statusCode = 400;
          res.end('no');
        }
      }
    });
    try {
      await fetch(`${web.callback}?error=zzz_unheard_of&error_description=qqq`);
      assert.equal(seen[0].support, null);
      assert.deepEqual(lines, []);
    } finally {
      await web.close();
    }
  });
});
