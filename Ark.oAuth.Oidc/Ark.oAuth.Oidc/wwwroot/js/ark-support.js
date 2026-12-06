/* ---------------------------------------------------------------------------
   Ark IdP admin console: the Support page (/{tenant}/admin/support).

   Talks only to the support API (/api/oauth/v1/support/...) and, for the list of
   clients, to the management API. Every value from the server reaches the page
   through textContent, never innerHTML: a skill's text is the package's own, but
   a client name or a redirect URI is somebody else's.

   What is pasted is sent in the body of a POST (JSON, same origin) and is never
   put into the address bar, the history or storage: it is often a URL with an
   authorization code in it.
   --------------------------------------------------------------------------- */
(function () {
    "use strict";

    var root = document.getElementById("ark-support");
    if (!root) return;
    var APP_ROOT = root.dataset.appRoot || "";
    var TENANT_ID = root.dataset.tenantId || "";
    var API = APP_ROOT + "/api/oauth/v1";

    var LIBRARIES = { server: "server", dotnet: ".NET", python: "Python", node: "Node", browser: "browser", rust: "Rust" };
    var WHO = { developer: "the application's developer", operator: "this server's operator", hosting: "whoever runs the proxy or firewall" };
    var SEVERITY_BADGE = { error: "ark-badge-warn", warning: "ark-badge-warn", info: "ark-badge-off" };

    var skills = [];

    // ---------------------------------------------------------------- helpers

    function byId(id) { return document.getElementById(id); }

    /** Builds an element. Children are nodes or strings (as text, never markup). */
    function el(tag, attrs, children) {
        var node = document.createElement(tag);
        if (attrs) Object.keys(attrs).forEach(function (k) {
            var v = attrs[k];
            if (v === null || v === undefined || v === false) return;
            if (k === "class") node.className = v;
            else if (k === "text") node.textContent = v;
            else node.setAttribute(k, v === true ? "" : String(v));
        });
        (children || []).forEach(function (c) {
            if (c === null || c === undefined || c === false) return;
            node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
        });
        return node;
    }

    function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); return node; }

    function toast(message) {
        var t = el("div", { class: "ark-toast ark-toast-e", text: message });
        byId("ark-toasts").appendChild(t);
        setTimeout(function () { t.remove(); }, 6000);
    }

    /** The body is read before the status is judged: a refusal carries { error, code, msg }. */
    function request(url, options) {
        return fetch(url, options).then(function (r) {
            return r.text().then(function (text) {
                var payload = null;
                try { payload = text ? JSON.parse(text) : null; } catch (e) { payload = null; }
                if (r.ok) return payload || {};
                // No JSON body: something other than the API answered, most often the sign-in
                // page, because the session ended.
                var error = new Error((payload && payload.msg) || (r.status === 401 || r.status === 302
                    ? "Your session has ended. Reload the page and sign in again."
                    : r.status + " " + r.statusText));
                error.status = r.status;
                throw error;
            });
        });
    }

    function getJson(url) { return request(url, { headers: { Accept: "application/json" }, credentials: "same-origin" }); }

    function postJson(url, body) {
        return request(url, {
            method: "POST", credentials: "same-origin",
            headers: { "Content-Type": "application/json", Accept: "application/json" },
            body: JSON.stringify(body)
        });
    }

    // ---------------------------------------------------------------- one skill, drawn

    function row(dl, label, content) {
        if (!content) return;
        dl.appendChild(el("dt", { text: label }));
        dl.appendChild(typeof content === "string" ? el("dd", { text: content }) : el("dd", null, [content]));
    }

    function confirmList(steps) {
        if (!steps || !steps.length) return null;
        return el("ol", null, steps.map(function (s) {
            return el("li", null, [
                s["do"] || "",
                s.run ? el("code", { class: "ark-support-run", text: s.run }) : null,
                s.expect ? el("div", { class: "ark-note", text: "Expect: " + s.expect }) : null
            ]);
        }));
    }

    function fixList(fixes, library) {
        if (!fixes || !fixes.length) return null;
        return el("ol", null, fixes.map(function (f) {
            var settings = f.settings || {};
            var names = Object.keys(settings).sort().filter(function (name) {
                return !library || name === library || name === "server";
            });
            return el("li", null, [
                el("span", { class: "ark-support-who", title: WHO[f.who] || f.who, text: f.who }),
                f["do"] || ""
            ].concat(names.map(function (name) {
                return el("code", { class: "ark-support-setting" }, [el("b", { text: (LIBRARIES[name] || name) + ": " }), settings[name]]);
            })));
        }));
    }

    function plainList(items) {
        if (!items || !items.length) return null;
        return el("ul", null, items.map(function (i) { return el("li", { text: i }); }));
    }

    /** A match of a diagnosis, or a skill opened from the list: the same shape, drawn the same way. */
    function skillCard(s, library) {
        var head = [el("h3", { text: s.title })];
        if (s.confidence) head.push(el("span", {
            class: "ark-badge " + (s.confidence === "high" ? "ark-badge-ok" : s.confidence === "medium" ? "ark-badge-warn" : "ark-badge-off"),
            text: s.confidence === "high" ? "fits" : s.confidence === "medium" ? "likely" : "possible"
        }));
        head.push(el("span", { class: "ark-support-id", text: s.id }));

        var dl = el("dl");
        row(dl, "Looks like", s.looks_like);
        row(dl, "Cause", s.cause);
        row(dl, "Confirm", confirmList(s.confirm));
        row(dl, "Fix", fixList(s.fix, library));
        row(dl, "Avoid", plainList(s.avoid));
        row(dl, "Standards", (s.standards || []).join(", "));
        row(dl, "Read more", (s.docs || []).join(", "));
        return el("article", { class: "ark-support-match" }, [el("header", null, head), dl]);
    }

    // ---------------------------------------------------------------- what the server sees

    function findingsList(findings) {
        return el("ul", { class: "ark-support-findings" }, (findings || []).map(function (f) {
            var body = [f.message];
            if (f.skill) {
                var open = el("button", { type: "button", class: "ark-btn-ghost ark-btn-sm", text: "Explain" });
                open.addEventListener("click", function () { openSkill(f.skill); });
                body.push(" ", open);
            }
            return el("li", null, [
                el("span", { class: "ark-badge " + (SEVERITY_BADGE[f.severity] || "ark-badge-off"), text: f.severity }),
                el("span", null, body)
            ]);
        }));
    }

    function drawSeen(data) {
        var host = clear(byId("sp-seen"));
        if (data.client) {
            host.appendChild(el("p", { class: "ark-support-seen-title", text: "Client " + data.client.client_id }));
            host.appendChild(data.client.findings && data.client.findings.length
                ? findingsList(data.client.findings)
                : el("p", { class: "ark-note", text: "Nothing about its registration looks wrong." }));
        }
        if (data.server) {
            host.appendChild(el("p", { class: "ark-support-seen-title", text: "This server" }));
            host.appendChild(findingsList(data.server.findings));
        }
        byId("sp-seen-panel").hidden = !(data.client || data.server);
    }

    // ---------------------------------------------------------------- diagnose

    function selectedClient() {
        var value = byId("sp-client").value;
        return value ? { tenant_id: TENANT_ID, client_id: value } : {};
    }

    function diagnose(event) {
        event.preventDefault();
        var text = byId("sp-text").value;
        if (!text.trim()) { byId("sp-text").focus(); return; }
        var status = parseInt(byId("sp-status").value, 10);
        var library = byId("sp-library").value || null;
        var body = Object.assign({ text: text, status: isNaN(status) ? null : status, library: library }, selectedClient());

        byId("sp-go").disabled = true;
        postJson(API + "/support/diagnose", body).then(function (res) {
            var matches = (res.data.report && res.data.report.matches) || [];
            var host = clear(byId("sp-result"));
            byId("sp-result-hint").textContent = res.msg || "";
            if (!matches.length)
                host.appendChild(el("p", { class: "ark-note", text: "Nothing known fits. The message word for word, the address in the address bar and the HTTP status are what narrows it down; the list below is everything that is known." }));
            matches.forEach(function (m) { host.appendChild(skillCard(m, library)); });
            byId("sp-result-panel").hidden = false;
            drawSeen(res.data);
            byId("sp-result-panel").scrollIntoView({ block: "start", behavior: "smooth" });
        }).catch(function (e) { toast(e.message); }).then(function () { byId("sp-go").disabled = false; });
    }

    function checkOnly() {
        var c = selectedClient();
        var query = c.client_id ? "?tenant_id=" + encodeURIComponent(c.tenant_id) + "&client_id=" + encodeURIComponent(c.client_id) : "";
        getJson(API + "/support/check" + query).then(function (res) {
            byId("sp-result-panel").hidden = true;
            drawSeen(res.data);
            byId("sp-seen-panel").scrollIntoView({ block: "start", behavior: "smooth" });
        }).catch(function (e) { toast(e.message); });
    }

    // ---------------------------------------------------------------- the list

    function openSkill(id) {
        getJson(API + "/support/skills/" + encodeURIComponent(id)).then(function (res) {
            var host = clear(byId("sp-result"));
            byId("sp-result-hint").textContent = "from the list";
            host.appendChild(skillCard(res.data, byId("sp-library").value || null));
            byId("sp-result-panel").hidden = false;
            byId("sp-result-panel").scrollIntoView({ block: "start", behavior: "smooth" });
        }).catch(function (e) { toast(e.message); });
    }

    function drawSkills() {
        var filter = byId("sp-filter").value.trim().toLowerCase();
        var shown = skills.filter(function (s) {
            return !filter || (s.id + " " + s.title + " " + s.area + " " + s.looks_like).toLowerCase().indexOf(filter) >= 0;
        });
        var host = clear(byId("sp-skills"));
        if (!shown.length) { host.appendChild(el("span", { class: "ark-empty", text: "Nothing matches the filter." })); return; }

        var body = el("tbody", null, shown.map(function (s) {
            var open = el("button", { type: "button", class: "ark-support-open", text: s.title });
            open.addEventListener("click", function () { openSkill(s.id); });
            return el("tr", null, [
                el("td", null, [open, el("div", { class: "ark-support-id", text: s.id })]),
                el("td", { text: s.area }),
                el("td", { class: "ark-support-looks", text: s.looks_like })
            ]);
        }));
        host.appendChild(el("table", { class: "ark-support-skills" }, [
            el("thead", null, [el("tr", null, [el("th", { text: "Issue" }), el("th", { text: "Area" }), el("th", { text: "Usually taken for" })])]),
            body
        ]));
    }

    // ---------------------------------------------------------------- start

    byId("sp-form").addEventListener("submit", diagnose);
    byId("sp-check").addEventListener("click", checkOnly);
    byId("sp-filter").addEventListener("input", drawSkills);

    getJson(API + "/support/skills").then(function (res) {
        skills = res.data.skills || [];
        byId("sp-lexicon-hint").textContent = skills.length + " known issues, lexicon of " + res.data.updated;
        drawSkills();
    }).catch(function (e) {
        clear(byId("sp-skills")).appendChild(el("span", { class: "ark-empty", text: e.message }));
    });

    getJson(API + "/client/list").then(function (res) {
        var select = byId("sp-client");
        (res.data || []).filter(function (c) { return (c.tenant_id || "") === TENANT_ID; })
            .sort(function (a, b) { return String(a.client_id).localeCompare(String(b.client_id)); })
            .forEach(function (c) {
                var name = c.client_name || c.display || c.name;
                select.add(new Option(name && name !== c.client_id ? name + " (" + c.client_id + ")" : c.client_id, c.client_id));
            });
    }).catch(function () { /* the page works without the list: the client check is optional */ });
})();
