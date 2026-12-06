// ARK Identity host — "try a real sign-in".
//
// The authorization code flow with PKCE, as a public client, run entirely by this page against
// the live identity provider: build the request, come back with a code, exchange it, verify the
// ID token against the provider's published keys, read UserInfo, sign out at the provider.
//
// Nothing goes to this site's server. The PKCE verifier, state and nonce live in sessionStorage
// for the length of the round trip; the tokens live in this page's memory and nowhere else.
// Everything the provider returns is written with textContent: it is data, never markup.
(function () {
    'use strict';

    var el = document.querySelector('[data-try]');
    if (!el) return;

    var cfg = {
        authority: el.getAttribute('data-authority'),
        clientId: el.getAttribute('data-client-id'),
        redirectUri: el.getAttribute('data-redirect-uri'),
        scope: el.getAttribute('data-scope'),
        host: el.getAttribute('data-host')
    };
    var KEY = 'ark-try-request', OUT = 'ark-try-signout';
    var subtle = window.crypto && window.crypto.subtle;

    function q(name) { return el.querySelector('[data-try-' + name + ']'); }
    function show(name) { q(name).hidden = false; }
    function step(name, state) {
        var li = el.querySelector('[data-step="' + name + '"]');
        if (li) li.className = state ? 'is-' + state : '';
    }
    function fail(message, at) {
        var box = q('error');
        box.textContent = message;
        box.hidden = false;
        if (at) step(at, 'bad');
    }
    function row(list, name, value) {
        var dt = document.createElement('dt'), dd = document.createElement('dd');
        dt.textContent = name;
        dd.textContent = value;
        list.appendChild(dt);
        list.appendChild(dd);
    }
    function check(text, ok) {
        var li = document.createElement('li');
        li.textContent = text;
        if (ok === false) li.className = 'is-bad';
        q('checks').appendChild(li);
        return ok !== false;
    }

    // ---- encoding ------------------------------------------------------------------------

    function b64url(bytes) {
        var s = '';
        new Uint8Array(bytes).forEach(function (b) { s += String.fromCharCode(b); });
        return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }
    function fromB64url(text) {
        var s = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
        var bytes = new Uint8Array(s.length);
        for (var i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i);
        return bytes;
    }
    function random(n) { return b64url(crypto.getRandomValues(new Uint8Array(n))); }
    function sha256(text) { return subtle.digest('SHA-256', new TextEncoder().encode(text)); }
    function json(part) { return JSON.parse(new TextDecoder().decode(fromB64url(part))); }
    function when(seconds) {
        return typeof seconds === 'number' ? new Date(seconds * 1000).toISOString().replace('.000Z', 'Z') + '  (' + seconds + ')' : String(seconds);
    }
    function shorten(token) { return token.length > 64 ? token.slice(0, 40) + '…' + token.slice(-12) + '  (' + token.length + ' characters)' : token; }

    // ---- the provider --------------------------------------------------------------------

    var discovery = null;
    function discover() {
        if (discovery) return Promise.resolve(discovery);
        return fetch(cfg.authority + '/.well-known/openid-configuration', { headers: { Accept: 'application/json' } })
            .then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
            .then(function (doc) {
                // A document that names another issuer is not this provider's, whatever served it.
                if (doc.issuer !== cfg.authority) throw new Error('the discovery document names a different issuer');
                discovery = doc;
                return doc;
            });
    }
    function cannotReach(error) {
        return 'This page could not read ' + cfg.host + "'s discovery document (" + error.message + '). ' +
            'If the provider is up, it has not been told to answer this site: add ' + location.origin +
            ' to its Oidc:CorsOrigins.';
    }

    // ---- 1 · build the request, and go ----------------------------------------------------

    function start() {
        show('start');
        step('request', 'now');
        var list = q('request'), button = q('go'), note = q('discovery');

        var request = { verifier: random(48), state: random(24), nonce: random(24) };
        sha256(request.verifier).then(function (hash) {
            var challenge = b64url(hash);
            row(list, 'client_id', cfg.clientId);
            row(list, 'redirect_uri', cfg.redirectUri);
            row(list, 'response_type', 'code');
            row(list, 'scope', cfg.scope);
            row(list, 'code_challenge', challenge);
            row(list, 'code_challenge_method', 'S256');
            row(list, 'state', request.state);
            row(list, 'nonce', request.nonce);

            return discover().then(function (doc) {
                note.textContent = 'Discovery read from ' + cfg.authority + '. The authorization endpoint is ' + doc.authorization_endpoint + '.';
                note.className = 'lp-note is-ok';
                button.disabled = false;
                button.addEventListener('click', function () {
                    sessionStorage.setItem(KEY, JSON.stringify(request));
                    var query = new URLSearchParams({
                        client_id: cfg.clientId, redirect_uri: cfg.redirectUri, response_type: 'code',
                        scope: cfg.scope, code_challenge: challenge, code_challenge_method: 'S256',
                        state: request.state, nonce: request.nonce
                    });
                    location.assign(doc.authorization_endpoint + '?' + query.toString());
                });
            });
        }).catch(function (error) {
            note.hidden = true;
            fail(cannotReach(error), 'request');
        });
    }

    // ---- 3 and 4 · back with a code: exchange it, then check what came back -----------------

    function finish(params) {
        var saved = null;
        try { saved = JSON.parse(sessionStorage.getItem(KEY) || 'null'); } catch (e) { saved = null; }
        sessionStorage.removeItem(KEY);
        // The one-time code has done its job in the address bar; it does not stay in history.
        history.replaceState(null, '', location.pathname);

        step('request', 'done');
        if (params.get('error')) {
            step('signin', 'bad');
            // An error response carries the state too. Without the one this tab sent, the words in
            // the address are anybody's, so they are not shown on this site's page.
            if (!saved || saved.state !== params.get('state'))
                return fail('An error response came back that this tab did not ask for, so it is not shown. Start again.');
            return fail('The provider answered ' + params.get('error') +
                (params.get('error_description') ? ': ' + params.get('error_description') : '') + '.');
        }
        step('signin', 'done');
        if (!saved || saved.state !== params.get('state')) {
            return fail('The state that came back is not the one this tab sent, so the response is not used. Start again.', 'exchange');
        }

        var tokens, header, claims, doc;
        step('exchange', 'now');
        discover().then(function (d) {
            doc = d;
            show('result');
            check('state matches the one this tab sent');
            // RFC 9207: the response names its issuer, which closes the mix-up attack.
            if (params.get('iss') !== null) {
                if (!check('iss in the response is ' + params.get('iss'), params.get('iss') === doc.issuer))
                    throw new Error('the response came from a different issuer');
            }
            return fetch(doc.token_endpoint, {
                method: 'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
                body: new URLSearchParams({
                    grant_type: 'authorization_code', code: params.get('code'), redirect_uri: cfg.redirectUri,
                    client_id: cfg.clientId, code_verifier: saved.verifier
                }).toString()
            });
        }).then(function (r) {
            return r.json().then(function (body) {
                if (!r.ok) throw new Error('the token endpoint answered ' + (body.error || r.status) +
                    (body.error_description ? ': ' + body.error_description : ''));
                return body;
            });
        }).then(function (body) {
            tokens = body;
            check('code exchanged with the PKCE verifier: ' + tokens.token_type + ' token, ' + tokens.expires_in + ' s');
            step('exchange', 'done');
            step('verify', 'now');

            var parts = (tokens.id_token || '').split('.');
            if (parts.length !== 3) throw new Error('the response carries no ID token');
            header = json(parts[0]);
            claims = json(parts[1]);
            return fetch(doc.jwks_uri, { headers: { Accept: 'application/json' } })
                .then(function (r) { return r.json(); })
                .then(function (jwks) {
                    var key = (jwks.keys || []).filter(function (k) { return k.kid === header.kid; })[0];
                    if (!key || header.alg !== 'RS256') throw new Error('no published key matches the token (kid ' + header.kid + ')');
                    return subtle.importKey('jwk', { kty: key.kty, n: key.n, e: key.e, alg: 'RS256', ext: true },
                        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
                })
                .then(function (key) {
                    return subtle.verify('RSASSA-PKCS1-v1_5', key, fromB64url(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1]));
                });
        }).then(function (signed) {
            var now = Date.now() / 1000;
            var audience = [].concat(claims.aud || []);
            var ok = check('signature verifies against the published key ' + header.kid + ' (' + header.alg + ')', signed);
            ok = check('iss is ' + claims.iss, claims.iss === doc.issuer) && ok;
            ok = check('aud is this client, ' + cfg.clientId, audience.indexOf(cfg.clientId) >= 0) && ok;
            ok = check('nonce is the one this tab sent', claims.nonce === saved.nonce) && ok;
            ok = check('not expired: exp ' + when(claims.exp), typeof claims.exp === 'number' && claims.exp > now - 60) && ok;
            if (!ok) throw new Error('the ID token did not pass every check, so it is not trusted');
            if (!claims.at_hash) return true;
            return sha256(tokens.access_token).then(function (hash) {
                return check('at_hash ties the ID token to this access token', b64url(hash.slice(0, 16)) === claims.at_hash);
            });
        }).then(function () {
            step('verify', 'done');
            var list = q('claims');
            Object.keys(claims).forEach(function (name) {
                var value = claims[name];
                row(list, name, (name === 'exp' || name === 'iat' || name === 'auth_time' || name === 'nbf' || name === 'updated_at') ? when(value)
                    : typeof value === 'object' ? JSON.stringify(value) : String(value));
            });
            show('idtoken');

            var response = q('response');
            row(response, 'token_type', String(tokens.token_type));
            row(response, 'expires_in', tokens.expires_in + ' s');
            row(response, 'scope', String(tokens.scope || cfg.scope));
            row(response, 'access_token', shorten(tokens.access_token));
            row(response, 'id_token', shorten(tokens.id_token));
            row(response, 'refresh_token', tokens.refresh_token ? 'issued' : 'none: offline_access was not asked for');
            show('tokens');
            step('signout', 'now');
            q('signout').addEventListener('click', function () { signOut(doc, tokens.id_token); });

            return fetch(doc.userinfo_endpoint, { headers: { Authorization: 'Bearer ' + tokens.access_token, Accept: 'application/json' } })
                .then(function (r) { return r.ok ? r.json() : null; })
                .then(function (info) {
                    if (!info) return;
                    check('UserInfo answers for the same subject', info.sub === claims.sub);
                    row(response, 'userinfo', JSON.stringify(info));
                })
                .catch(function () { /* UserInfo is extra; the sign-in above already stands. */ });
        }).catch(function (error) {
            var current = el.querySelector('.lp-flow .is-now');
            fail('The sign-in could not be completed: ' + error.message + '.', current ? current.getAttribute('data-step') : null);
        });
    }

    // ---- 5 · sign out at the provider -------------------------------------------------------

    function signOut(doc, idToken) {
        var state = random(24);
        sessionStorage.setItem(OUT, state);
        location.assign(doc.end_session_endpoint + '?' + new URLSearchParams({
            id_token_hint: idToken, client_id: cfg.clientId, post_logout_redirect_uri: cfg.redirectUri, state: state
        }).toString());
    }

    function signedOut() {
        sessionStorage.removeItem(OUT);
        history.replaceState(null, '', location.pathname);
        ['request', 'signin', 'exchange', 'verify', 'signout'].forEach(function (name) { step(name, 'done'); });
        show('out');
    }

    // ---- which moment of the flow is this page load? ----------------------------------------

    if (!subtle || !window.fetch || !window.URLSearchParams) {
        return fail('This browser has no Web Crypto, or the page is not served over HTTPS, so PKCE cannot be done here.');
    }
    var params = new URLSearchParams(location.search);
    var out = sessionStorage.getItem(OUT);
    if (params.has('code') || params.has('error')) finish(params);
    else if (out && params.get('state') === out) signedOut();
    else start();
})();
