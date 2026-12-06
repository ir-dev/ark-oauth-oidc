// ARK Identity host — landing page behaviour: copy buttons, code tabs, sections easing in, and the
// live provider's status. No framework and no third-party script; the page reads fine with this
// file blocked.
(function () {
    'use strict';

    var root = document.querySelector('.lp');
    var calm = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    // ---- copy ---------------------------------------------------------------------------

    var copyIcon = document.querySelector('.lp-copy svg');

    function copy(button, text) {
        if (!navigator.clipboard) return;
        navigator.clipboard.writeText(text).then(function () {
            button.classList.add('done');
            button.setAttribute('title', 'Copied');
            setTimeout(function () { button.classList.remove('done'); button.removeAttribute('title'); }, 1400);
        });
    }

    // Every code panel gets a copy button for whichever panel is showing.
    document.querySelectorAll('.lp-code').forEach(function (panel) {
        if (!copyIcon) return;
        var button = document.createElement('button');
        button.type = 'button';
        button.className = 'lp-copy';
        button.setAttribute('aria-label', 'Copy code');
        button.appendChild(copyIcon.cloneNode(true));
        button.addEventListener('click', function () {
            var visible = panel.querySelector('pre:not([hidden])');
            if (visible) copy(button, visible.innerText.trim());
        });
        panel.appendChild(button);
    });

    document.addEventListener('click', function (e) {
        var target = e.target.closest('[data-copy]');
        if (target) copy(target, target.getAttribute('data-copy'));
    });

    // ---- tabs ---------------------------------------------------------------------------

    document.querySelectorAll('[data-tabs]').forEach(function (group) {
        var tabs = Array.prototype.slice.call(group.querySelectorAll('[data-tab]'));
        function select(tab) {
            tabs.forEach(function (t) {
                t.setAttribute('aria-selected', t === tab ? 'true' : 'false');
                t.tabIndex = t === tab ? 0 : -1;
            });
            group.querySelectorAll('[data-panel]').forEach(function (p) {
                p.hidden = p.getAttribute('data-panel') !== tab.getAttribute('data-tab');
            });
        }
        tabs.forEach(function (tab, i) {
            tab.tabIndex = i === 0 ? 0 : -1;
            tab.addEventListener('click', function () { select(tab); });
            tab.addEventListener('keydown', function (e) {
                if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
                var next = tabs[(i + (e.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length];
                select(next);
                next.focus();
            });
        });
    });

    // ---- sections ease in, the headline numbers count up ----------------------------------

    function countUp(el) {
        var target = parseInt(el.getAttribute('data-count'), 10);
        if (!target || calm) return;
        var start = null;
        function frame(now) {
            if (start === null) start = now;
            var t = Math.min(1, (now - start) / 900);
            var eased = 1 - Math.pow(1 - t, 3);
            el.textContent = Math.round(target * eased).toLocaleString('en-US');
            if (t < 1) requestAnimationFrame(frame);
        }
        requestAnimationFrame(frame);
    }

    if (root && 'IntersectionObserver' in window && !calm) {
        root.classList.add('lp-js');
        var seen = new IntersectionObserver(function (entries) {
            entries.forEach(function (entry) {
                if (!entry.isIntersecting) return;
                entry.target.classList.add('is-in');
                seen.unobserve(entry.target);
            });
        }, { rootMargin: '0px 0px -8% 0px', threshold: 0.06 });
        document.querySelectorAll('[data-reveal]').forEach(function (el, i) {
            // Cards in one row arrive one after another, not all at once.
            el.style.transitionDelay = (i % 4) * 60 + 'ms';
            seen.observe(el);
        });
        // Anything still waiting after a few seconds is shown regardless: a page that was
        // printed, or opened in a background tab, must never be left half blank.
        setTimeout(function () {
            document.querySelectorAll('[data-reveal]:not(.is-in)').forEach(function (el) {
                var box = el.getBoundingClientRect();
                if (box.top < window.innerHeight) el.classList.add('is-in');
            });
        }, 2500);
        window.addEventListener('beforeprint', function () {
            document.querySelectorAll('[data-reveal]').forEach(function (el) { el.classList.add('is-in'); });
        });
    }
    document.querySelectorAll('[data-count]').forEach(countUp);

    // ---- the live provider ---------------------------------------------------------------
    // /live/status is this server's own reading of the live provider's discovery document and
    // key set. The page only draws what it says.

    var card = document.querySelector('[data-live]');
    if (card && window.fetch) {
        var dots = document.querySelectorAll('[data-live-dot]');
        var text = card.querySelector('[data-live-text]');
        var keys = card.querySelector('[data-live-keys]');
        var grants = card.querySelector('[data-live-grants]');
        var caps = card.querySelector('[data-live-caps]');
        var note = card.querySelector('[data-live-note]');
        var ready = document.querySelector('[data-live-ready]');
        var line = document.querySelector('[data-live-line]');

        var names = {
            'authorization_code': 'code', 'refresh_token': 'refresh', 'client_credentials': 'client credentials',
            'urn:ietf:params:oauth:grant-type:device_code': 'device',
            'urn:ietf:params:oauth:grant-type:token-exchange': 'token exchange'
        };

        function setDots(cls) { dots.forEach(function (d) { d.className = 'lp-dot ' + cls; }); }
        function chip(label) { var li = document.createElement('li'); li.textContent = label; return li; }

        function draw(status) {
            if (status.state === 'live') {
                setDots('ok');
                text.textContent = 'live · answered in ' + status.ms + ' ms';
                keys.textContent = status.keyIds.length + (status.keyIds.length === 1 ? ' key' : ' keys') +
                    ' · ' + (status.signingAlgs.join(', ') || 'RS256');
                grants.textContent = status.grantTypes.map(function (g) { return names[g] || g; }).join(' · ');
                grants.title = status.grantTypes.join('\n');
                caps.textContent = '';
                [[status.pkceS256, 'PKCE S256'], [status.issuerInResponse, 'iss in response'],
                 [status.pushedRequests, 'PAR'], [status.deviceFlow, 'device flow'],
                 [status.backChannelLogout, 'back-channel logout'], [status.tokenExchange, 'A2A token exchange'],
                 [status.dynamicRegistration, 'dynamic registration']]
                    .forEach(function (c) { if (c[0]) caps.appendChild(chip(c[1])); });
                caps.hidden = caps.children.length === 0;
                if (ready) { ready.textContent = 'live'; ready.className = 'lp-ready-state ok'; }
                if (line) line.textContent = status.host + ' is live: discovery and ' + status.keyIds.length +
                    (status.keyIds.length === 1 ? ' signing key' : ' signing keys') + ' answered in ' + status.ms + ' ms.';
            } else {
                setDots('wait');
                text.textContent = 'not live yet';
                keys.textContent = '—';
                grants.textContent = '—';
                caps.hidden = true;
                if (note) note.textContent = status.reason || 'Not answering yet.';
                if (ready) { ready.textContent = 'not live yet'; ready.className = 'lp-ready-state wait'; }
                if (line) line.textContent = status.reason || 'Not answering yet.';
            }
        }

        function check() {
            fetch(card.getAttribute('data-live'), { headers: { Accept: 'application/json' } })
                .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
                .then(draw)
                .catch(function () { draw({ state: 'waiting', reason: 'The status check did not answer.' }); });
        }
        check();
        // A page left open keeps telling the truth.
        setInterval(function () { if (!document.hidden) check(); }, 60000);
    }

    // With no live provider configured the card is about this host: fetch its own discovery
    // document and key set, as a client pointed at the issuer would.
    var self = document.querySelector('[data-self-check]');
    var selfLink = document.querySelector('[data-self-discovery]');
    if (self && selfLink && window.fetch) {
        var selfDot = self.querySelector('[data-live-dot]');
        var selfText = self.querySelector('[data-live-text]');
        fetch(selfLink.href, { headers: { Accept: 'application/json' } })
            .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
            .then(function (doc) {
                return fetch(doc.jwks_uri).then(function (r) { return r.ok ? r.json() : { keys: [] }; })
                    .then(function (jwks) {
                        var count = (jwks.keys || []).length;
                        selfDot.className = 'lp-dot ok';
                        selfText.textContent = 'live · ' + (doc.grant_types_supported || []).length + ' grant types · ' +
                            count + ' signing key' + (count === 1 ? '' : 's');
                    });
            })
            .catch(function () {
                selfDot.className = 'lp-dot bad';
                selfText.textContent = 'discovery not responding';
            });
    }
})();
