/* ---------------------------------------------------------------------------
   Ark IdP admin console.

   Talks only to the current management API (/api/oauth/v1/...) and links out to
   the current protocol surface (/{tenant}/oauth2/..., /{tenant}/.well-known/...).

   Differences from the v1 console this replaces, beyond the routes:

     * Columns are declared rather than generated with autoColumns. The client
       record grew RFC 7591 registration metadata, and a generated grid renders
       every column of it — including the tenant's rsa_private — as an editable
       text box. Clients are now edited in a form, and private keys are never
       sent back to the server or drawn on screen.
     * Entities that store a JSON list in a string column expose both shapes
       (`scopes` and `scopes_`). Both are written on save, so a payload cannot
       depend on JSON property order to be interpreted correctly.
     * No third-party helper libraries. Tabulator is the single external
       dependency, pinned; the toast and DOM helpers below are ~20 lines.

   One script, five pages. The console (/{tenant}/admin), the provisioning page
   (/{tenant}/admin/provisioning), the MCP page (/{tenant}/admin/mcp), the audit
   trail page (/{tenant}/admin/audit) and the data page (/{tenant}/admin/data)
   share it, and none of them draws all of it, so every
   section here is wired only when the elements it drives are actually present —
   see byId/on/fillSelect below. A section that binds blindly throws on the page
   that does not have it, which stops the script before the sections that page
   does have have been wired at all.
   --------------------------------------------------------------------------- */
(function () {
    "use strict";

    var root = document.getElementById("ark-admin");
    var APP_ROOT = root.dataset.appRoot || "";
    var TENANT_ID = root.dataset.tenantId || "";
    var PAGE = root.dataset.page || "console";
    var USER_PASSWORD_MODE = root.dataset.userPasswordMode || "auto";
    var API = APP_ROOT + "/api/oauth/v1";

    // ---------------------------------------------------------------- helpers

    function byId(id) { return document.getElementById(id); }

    /** Binds an event only if the element is on this page. Returns the element, or null. */
    function on(id, event, handler) {
        var element = byId(id);
        if (element) element.addEventListener(event, handler);
        return element;
    }

    /**
     * Repopulates a select, keeping the current selection when it still exists.
     *
     * Several selects are filled from the same three lists on both pages, and the load functions
     * run again after every save — rebuilding them by hand each time is how one of them ends up
     * silently resetting to its first option while the operator is looking at another panel.
     */
    function fillSelect(id, options, fallback, placeholder) {
        var select = byId(id);
        if (!select) return null;
        var current = select.value;
        select.innerHTML = "";
        if (placeholder) select.add(new Option(placeholder, ""));
        options.forEach(function (o) { select.add(new Option(o.label, o.value)); });
        var wanted = current || fallback || "";
        select.value = wanted;
        // A selection that no longer exists leaves value "" — which is the placeholder when there
        // is one, and the first real option when there is not.
        if (select.value !== wanted && !placeholder && select.options.length) select.selectedIndex = 0;
        return select;
    }

    function toast(kind, message, ms) {
        var host = document.getElementById("ark-toasts");
        var el = document.createElement("div");
        el.className = "ark-toast ark-toast-" + kind;
        el.textContent = message;
        host.appendChild(el);
        setTimeout(function () { el.remove(); }, ms || 3500);
    }

    /**
     * One request path for the whole console.
     *
     * The body is read before the status is judged, because the provisioning and activation
     * endpoints answer a refusal with a real HTTP status *and* an { error, code, msg } body —
     * "that client name is taken" is a 409. Throwing on !r.ok before reading would have replaced
     * that sentence with "409 Conflict", which tells the operator nothing they can act on.
     */
    function request(url, options) {
        return fetch(url, options).then(function (r) {
            return r.text().then(function (text) {
                var payload = null;
                try { payload = text ? JSON.parse(text) : null; } catch (e) { payload = null; }
                if (r.ok) return payload || {};
                // No JSON body means something other than the API answered — most often the
                // sign-in page, because the session expired.
                var err = new Error((payload && payload.msg) || (r.status + " " + r.statusText));
                err.status = r.status;
                err.payload = payload;
                throw err;
            });
        });
    }

    function getJson(url) {
        return request(url, { headers: { Accept: "application/json" } });
    }

    function postJson(url, body) {
        return request(url, {
            method: "POST",
            body: JSON.stringify(body),
            headers: { Accept: "application/json", "Content-Type": "application/json" }
        });
    }

    // Every management endpoint answers { error, msg, data }. Surface both outcomes the
    // same way so a failed save is never mistaken for a successful one. `reported` marks an
    // error whose message is already on screen, so a caller's own catch cannot toast it twice.
    function save(url, body, okMessage) {
        return postJson(url, body).then(function (res) {
            if (res && res.error) {
                var err = new Error(res.msg || "request failed");
                err.payload = res;
                err.reported = true;
                toast("f", err.message, 6000);
                throw err;
            }
            toast("s", okMessage || (res && res.msg) || "saved", 3000);
            return res;
        }).catch(function (err) {
            if (!err.reported) {
                toast("f", err.message, 6000);
                err.reported = true;
            }
            throw err;
        });
    }

    // ------------------------------------------------------------------- logos

    /**
     * Draws a logo into a fixed frame, or marks the frame empty.
     *
     * One helper for all three places a logo appears — the client editor, the provisioning form
     * and the grid thumbnail — so they cannot drift apart. The frame keeps its size either way:
     * a grid whose row height depends on whether a logo happens to be set combs up and down as
     * images load, and "no logo" is a state worth being able to see rather than blank space.
     */
    function paintLogo(box, value, alt) {
        box.innerHTML = "";
        var url = (value || "").trim();
        box.dataset.empty = url ? "false" : "true";
        if (!url) return;
        var img = document.createElement("img");
        img.alt = alt || "";
        // A URL that 404s must not leave an empty frame claiming a logo is set.
        img.addEventListener("error", function () {
            box.innerHTML = "";
            box.dataset.empty = "true";
        });
        img.src = url;
        box.appendChild(img);
    }

    var LOGO_MAX_BYTES = 256 * 1024;

    /**
     * Wires up one logo field: text box, live preview, upload and remove.
     *
     * Uploads are inlined as data URIs rather than written to disk, so a logo needs no upload
     * directory, no static file route and no second thing to back up — at the cost of a size
     * limit, since the value travels in every page that renders it.
     */
    function bindLogoField(prefix) {
        var input = document.getElementById(prefix + "-client_logo");
        var preview = document.getElementById(prefix + "-logo-preview");
        var file = document.getElementById(prefix + "-logo-file");
        if (!input || !preview) return;

        function repaint() { paintLogo(preview, input.value, ""); }

        input.addEventListener("input", repaint);
        var pick = document.getElementById(prefix + "-logo-pick");
        if (pick) pick.addEventListener("click", function () { file.click(); });
        var clear = document.getElementById(prefix + "-logo-clear");
        if (clear) clear.addEventListener("click", function () {
            input.value = "";
            if (file) file.value = "";
            repaint();
        });
        if (file) file.addEventListener("change", function (e) {
            var chosen = e.target.files && e.target.files[0];
            if (!chosen) return;
            if (chosen.size > LOGO_MAX_BYTES) {
                toast("w", "that image is larger than 256 KB - host it and paste the URL instead", 5000);
                file.value = "";
                return;
            }
            var reader = new FileReader();
            reader.onload = function (ev) {
                input.value = ev.target.result;
                repaint();
            };
            reader.readAsDataURL(chosen);
        });
        repaint();
    }

    function el(html) {
        var t = document.createElement("template");
        t.innerHTML = html.trim();
        return t.content.firstElementChild;
    }

    /**
     * Escapes text for a Tabulator formatter. A string a custom formatter returns is inserted as
     * HTML, and the values below are registration data — client_name in particular arrives from
     * dynamic registration and provisioning unchecked — so returning one raw ran its markup in
     * the operator's console with the operator's authority.
     */
    function esc(value) {
        return String(value === undefined || value === null ? "" : value)
            .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
    }

    function lines(value) {
        return (value || "").split("\n").map(function (s) { return s.trim(); }).filter(Boolean);
    }

    /**
     * Whether a login identifier is an email address rather than a plain username.
     * Only used to decide whether a mailbox exists to send to — the server is what validates.
     */
    function isEmailAddress(value) {
        return /^[^@\s]+@[^@\s.]+\.[^@\s]+$/.test(value || "");
    }

    function usesEmailPasswordFlowFor(loginId, requested) {
        if (!isEmailAddress(loginId)) return false;
        if (USER_PASSWORD_MODE === "admin_managed") return false;
        if (USER_PASSWORD_MODE === "email_based") return true;
        return !!requested;
    }

    /** Writes a JSON-list property in both the shapes the entity exposes. */
    function setList(target, field, values) {
        target[field] = values;
        target[field + "_"] = JSON.stringify(values);
    }

    function listOf(record, field) {
        var v = record ? record[field] : null;
        if (Array.isArray(v)) return v;
        var raw = record ? record[field + "_"] : null;
        if (!raw) return [];
        try { return JSON.parse(raw) || []; } catch (e) { return []; }
    }

    function checkboxes(container, options, selected) {
        container.innerHTML = "";
        var chosen = selected || [];
        options.forEach(function (opt) {
            var id = container.id + "-" + opt.replace(/[^a-z0-9]+/gi, "_");
            var row = el('<div class="ark-check"><input type="checkbox" id="' + id + '" /><label for="' + id + '"></label></div>');
            var input = row.querySelector("input");
            input.value = opt;
            input.checked = chosen.indexOf(opt) > -1;
            row.querySelector("label").textContent = opt;
            container.appendChild(row);
        });
    }

    function checkedValues(container) {
        return Array.prototype.slice
            .call(container.querySelectorAll("input[type=checkbox]:checked"))
            .map(function (i) { return i.value; });
    }

    var GRANT_TYPES = [
        "authorization_code",
        "refresh_token",
        "client_credentials",
        "urn:ietf:params:oauth:grant-type:device_code",
        "urn:ietf:params:oauth:grant-type:token-exchange"
    ];
    var RESPONSE_TYPES = ["code"];

    // ------------------------------------------------------------------ state

    var state = { tenants: [], clients: [], users: [], claims: [], scopes: [] };
    var tables = {};
    var passwordDialog = null;

    function tenantOptions() {
        return state.tenants.reduce(function (acc, t) {
            acc[t.tenant_id] = t.name || t.tenant_id;
            return acc;
        }, {});
    }

    // ---------------------------------------------------------------- tenants

    /**
     * `applies` is optional: when given, the button is only drawn for rows it accepts, so an
     * action that cannot succeed for a row is not offered on that row at all.
     */
    function actionColumn(label, cls, handler, width, applies) {
        return {
            title: "",
            field: "__" + label.toLowerCase().replace(/\W+/g, "_"),
            width: width || 80,
            hozAlign: "center",
            headerSort: false,
            formatter: function (cell) {
                if (applies && !applies(cell.getRow().getData())) return "";
                return '<button type="button" class="' + (cls || "") + '">' + label + "</button>";
            },
            cellClick: function (e, cell) {
                if (applies && !applies(cell.getRow().getData())) return;
                handler(cell);
            }
        };
    }

    function bindUserPasswordDialog() {
        var modal = byId("user-password-modal");
        var backdrop = byId("user-password-modal-backdrop");
        var login = byId("user-password-login");
        var value = byId("user-password-value");
        var confirmValue = byId("user-password-confirm");
        var status = byId("user-password-status");
        var saveButton = byId("user-password-save");
        if (!modal || !backdrop || !login || !value || !confirmValue || !status || !saveButton) return;

        var current = null;

        function setStatus(message, kind) {
            status.textContent = message || "";
            status.style.color = kind === "error"
                ? "var(--ark-danger)"
                : kind === "success"
                    ? "var(--ark-success)"
                    : "var(--ark-fg-muted)";
        }

        function close() {
            current = null;
            modal.hidden = true;
            backdrop.hidden = true;
            login.value = "";
            value.value = "";
            confirmValue.value = "";
            saveButton.disabled = false;
            setStatus("");
        }

        function open(user) {
            current = user;
            login.value = user.email || "";
            value.value = "";
            confirmValue.value = "";
            saveButton.disabled = false;
            setStatus("Set a new sign-in password for this account.");
            modal.hidden = false;
            backdrop.hidden = false;
            setTimeout(function () { value.focus(); }, 0);
        }

        saveButton.addEventListener("click", function () {
            if (!current) return;
            var pw1 = value.value || "";
            var pw2 = confirmValue.value || "";
            if (!pw1.trim()) {
                setStatus("Enter a new password.", "error");
                value.focus();
                return;
            }
            if (pw1 !== pw2) {
                setStatus("The two password fields do not match.", "error");
                confirmValue.focus();
                return;
            }

            saveButton.disabled = true;
            setStatus("Updating password…");
            save(API + "/user/pw/set", { email: current.email, password: pw1 }, "password updated")
                .then(function () {
                    // Set, whatever the reload says: changing your own password ends this session too,
                    // and the list is then refused.
                    close();
                    return loadUsers().catch(function () { });
                }, function () {
                    saveButton.disabled = false;
                    setStatus("The password could not be updated. See the message above.", "error");
                });
        });

        ["user-password-cancel", "user-password-cancel-top"].forEach(function (id) {
            var button = byId(id);
            if (button) button.addEventListener("click", close);
        });
        backdrop.addEventListener("click", close);
        document.addEventListener("keydown", function (e) {
            if (e.key === "Escape" && !modal.hidden) close();
        });

        passwordDialog = { open: open, close: close };
    }

    function syncProvisionPasswordMode() {
        var toggle = byId("pv-send_activation_email");
        var note = byId("pv-password-mode-note");
        if (!toggle || !note) return;

        if (USER_PASSWORD_MODE === "admin_managed") {
            toggle.checked = false;
            toggle.disabled = true;
            note.innerHTML = "This host uses <code>ark_oauth_server:UserPasswordMode = admin_managed</code>, so new accounts start on <code>ark_oauth_server:DefaultPw</code> and operators set passwords directly.";
            return;
        }

        if (USER_PASSWORD_MODE === "email_based") {
            toggle.checked = true;
            toggle.disabled = true;
            note.innerHTML = "This host uses <code>ark_oauth_server:UserPasswordMode = email_based</code>, so email-address accounts are created in password-reset mode and sent an activation link.";
            return;
        }

        toggle.disabled = false;
        note.innerHTML = "A new account signs in with <code>ark_oauth_server:DefaultPw</code> unless the box above is ticked.";
    }

    function loadTenants() {
        return getJson(API + "/tenant/list").then(function (res) {
            state.tenants = res.data || [];

            if (byId("tbl_tenant") && !tables.tenant) {
                tables.tenant = new Tabulator("#tbl_tenant", {
                    data: state.tenants,
                    layout: "fitColumns",
                    columns: [
                        { title: "tenant_id", field: "tenant_id", editor: "input", widthGrow: 2 },
                        { title: "name", field: "name", editor: "input", widthGrow: 2 },
                        { title: "display", field: "display", editor: "input", widthGrow: 2 },
                        { title: "issuer (v1)", field: "issuer", editor: "input", widthGrow: 3 },
                        { title: "audience (v1)", field: "audience", editor: "input", widthGrow: 3 },
                        { title: "expire_mins", field: "expire_mins", editor: "number", width: 110 },
                        {
                            title: "key", field: "rsa_public", width: 80, hozAlign: "center", headerSort: false,
                            // The key itself is deliberately not rendered or editable. Rotation is a
                            // two-phase operation against the signing_keys table, not a text edit.
                            formatter: function (cell) {
                                return cell.getValue()
                                    ? '<span class="ark-badge ark-badge-ok">present</span>'
                                    : '<span class="ark-badge ark-badge-warn">on save</span>';
                            }
                        },
                        actionColumn("Save", "", function (cell) {
                            var row = Object.assign({}, cell.getRow().getData());
                            // Never send the key material back. The server keeps the stored pair
                            // when it is absent, and mints one for a tenant that has none.
                            delete row.rsa_private;
                            delete row.rsa_public;
                            save(API + "/tenant/upsert", row, "tenant saved").then(loadTenants).catch(function () { });
                        }),
                        {
                            title: "", width: 90, hozAlign: "center", headerSort: false,
                            formatter: function (cell) {
                                var d = cell.getRow().getData();
                                if (!d.tenant_id) return "";
                                return '<a href="' + APP_ROOT + "/" + encodeURIComponent(d.tenant_id) +
                                    '/.well-known/openid-configuration" target="_blank" rel="noopener">discovery</a>';
                            }
                        }
                    ]
                });
            } else if (tables.tenant) {
                tables.tenant.setData(state.tenants);
            }

            var options = state.tenants.map(function (t) {
                return { value: t.tenant_id, label: t.name || t.tenant_id };
            });
            fillSelect("sel-tenant", options, TENANT_ID, "Select tenant");   // access mapping
            fillSelect("pv-tenant_id", options, TENANT_ID);                  // provisioning
            fillSelect("av-tenant_id", options, TENANT_ID);                  // activation
        });
    }

    // ----------------------------------------------------------------- scopes

    function loadScopes() {
        return getJson(API + "/scope/list").then(function (res) {
            state.scopes = res.data || [];

            if (byId("tbl_scope") && !tables.scope) {
                tables.scope = new Tabulator("#tbl_scope", {
                    data: state.scopes,
                    layout: "fitColumns",
                    columns: [
                        { title: "name", field: "name", editor: "input", widthGrow: 2 },
                        { title: "display", field: "display", editor: "input", widthGrow: 2 },
                        { title: "description", field: "description", editor: "input", widthGrow: 3 },
                        {
                            // Edited as a comma separated list; normalised back to an array on save,
                            // so the cell holds a string between the edit and the save.
                            title: "claims unlocked", field: "claims", editor: "input", widthGrow: 3,
                            formatter: function (cell) {
                                var v = cell.getValue();
                                return esc(Array.isArray(v) ? v.join(", ") : (v || ""));
                            }
                        },
                        { title: "default", field: "is_default", editor: "tickCross", formatter: "tickCross", width: 90 },
                        { title: "consent", field: "require_consent", editor: "tickCross", formatter: "tickCross", width: 90 },
                        { title: "protocol", field: "is_protocol", formatter: "tickCross", width: 90 },
                        actionColumn("Save", "", function (cell) {
                            var row = Object.assign({}, cell.getRow().getData());
                            var claims = row.claims;
                            if (!Array.isArray(claims)) {
                                claims = (claims || "").split(",").map(function (s) { return s.trim(); }).filter(Boolean);
                            }
                            setList(row, "claims", claims);
                            save(API + "/scope/upsert", row, "scope saved")
                                .then(loadScopes).then(refreshScopePickers).catch(function () { });
                        }),
                        actionColumn("Delete", "ark-btn-danger", function (cell) {
                            var row = cell.getRow().getData();
                            if (!row.name) { cell.getRow().delete(); return; }
                            if (!confirm("Delete scope '" + row.name + "'?")) return;
                            save(API + "/scope/delete", row, "scope deleted")
                                .then(loadScopes).then(refreshScopePickers).catch(function () { });
                        })
                    ]
                });
            } else if (tables.scope) {
                tables.scope.setData(state.scopes);
            }
        });
    }

    function refreshScopePickers() {
        var box = byId("cl-scopes");
        if (box && box.dataset.clientOpen === "true") {
            var selected = checkedValues(box);
            checkboxes(box, state.scopes.map(function (s) { return s.name; }), selected);
        }
    }

    // ---------------------------------------------------------------- clients

    function loadClients() {
        return getJson(API + "/client/list").then(function (res) {
            state.clients = res.data || [];

            if (byId("tbl_client") && !tables.client) {
                tables.client = new Tabulator("#tbl_client", {
                    data: state.clients,
                    layout: "fitColumns",
                    columns: [
                        {
                            title: "", field: "client_logo", width: 54, hozAlign: "center", headerSort: false,
                            formatter: function (cell) {
                                var box = document.createElement("span");
                                box.className = "ark-logo-cell";
                                paintLogo(box, cell.getValue(), "");
                                return box;
                            }
                        },
                        { title: "tenant", field: "tenant_id", widthGrow: 1 },
                        { title: "client_id", field: "client_id", widthGrow: 2 },
                        {
                            title: "name", field: "client_name", widthGrow: 2,
                            formatter: function (cell) {
                                var d = cell.getRow().getData();
                                return esc(d.client_name || d.display || d.name || "");
                            }
                        },
                        { title: "type", field: "application_type", width: 90 },
                        {
                            // Marked as an agent, or evidently one: it lists callers, or another
                            // client lists it. The second kind is shown too, so a client that
                            // takes part in agent-to-agent calls is never invisible here.
                            title: "agent", field: "is_agent", width: 195, headerSort: true,
                            sorter: function (a, b, aRow, bRow) {
                                return agentRank(aRow.getData()) - agentRank(bRow.getData());
                            },
                            formatter: function (cell) { return agentCell(cell.getRow().getData()); }
                        },
                        {
                            title: "auth", field: "token_endpoint_auth_method", width: 165,
                            formatter: function (cell) {
                                var v = cell.getValue() || "";
                                var cls = v === "none" ? "ark-badge-warn" : "ark-badge-off";
                                return '<span class="ark-badge ' + cls + '">' + esc(v === "none" ? "public" : v) + "</span>";
                            }
                        },
                        {
                            title: "active", field: "is_active", width: 80, hozAlign: "center",
                            formatter: function (cell) {
                                return cell.getValue()
                                    ? '<span class="ark-badge ark-badge-ok">yes</span>'
                                    : '<span class="ark-badge ark-badge-off">no</span>';
                            }
                        },
                        actionColumn("Edit", "", function (cell) { openClient(cell.getRow().getData()); }),
                        {
                            title: "", width: 90, hozAlign: "center", headerSort: false,
                            formatter: function (cell) {
                                var d = cell.getRow().getData();
                                if (!d.client_id || !d.tenant_id) return "";
                                return '<a href="' + integrateUrl(d) + '" target="_blank" rel="noopener">setup</a>';
                            }
                        }
                    ]
                });
            } else if (tables.client) {
                tables.client.setData(state.clients);
            }
            applyAgentFilter();
            renderActivation();
            renderActivationTargets();
        });
    }

    // ------------------------------------------------------------- agents

    /**
     * What makes a client an agent, as far as this console can see: the mark an operator set, the
     * clients it lets call it, and the clients that let it call them.
     */
    function agentInfo(client) {
        var same = function (a, b) { return String(a || "").toLowerCase() === String(b || "").toLowerCase(); };
        var calledBy = listOf(client, "a2a_callers").map(function (c) { return c.client_id; });
        var calls = state.clients.filter(function (other) {
            return other.tenant_id === client.tenant_id && !same(other.client_id, client.client_id) &&
                listOf(other, "a2a_callers").some(function (c) { return same(c.client_id, client.client_id); });
        }).map(function (other) { return other.client_id; });
        var forUsers = state.clients.some(function (other) {
            return other.tenant_id === client.tenant_id &&
                listOf(other, "a2a_callers").some(function (c) { return same(c.client_id, client.client_id) && c.delegate_users; });
        });
        return {
            marked: client.is_agent === true,
            calledBy: calledBy,
            calls: calls,
            forUsers: forUsers,
            active: calledBy.length > 0 || calls.length > 0
        };
    }

    function agentRank(client) {
        var info = agentInfo(client);
        return info.marked ? 2 : info.active ? 1 : 0;
    }

    function agentCell(client) {
        var info = agentInfo(client);
        if (!info.marked && !info.active) return "";
        var why = [];
        if (info.marked) why.push("Marked as an agent.");
        else why.push("Takes part in agent-to-agent calls but is not marked as an agent. Open it to mark it.");
        if (info.calledBy.length) why.push("May be called by: " + info.calledBy.join(", ") + ".");
        if (info.calls.length) why.push("May call: " + info.calls.join(", ") + (info.forUsers ? " (on behalf of users at one or more)." : "."));
        if (!info.active) why.push("No caller is listed for it anywhere yet, so no agent token can be issued.");

        var box = document.createElement("span");
        box.className = "ark-agent-cell";
        box.title = why.join(" ");
        var badge = document.createElement("span");
        badge.className = "ark-badge " + (info.marked ? "ark-badge-agent" : "ark-badge-warn");
        badge.textContent = info.marked ? "agent" : "a2a, not marked";
        box.appendChild(badge);
        if (info.active) {
            var links = document.createElement("span");
            links.className = "ark-agent-links";
            // In: who may call it. Out: whom it may call.
            links.textContent = "\u2190" + info.calledBy.length + " \u2192" + info.calls.length;
            box.appendChild(links);
        }
        return box;
    }

    function applyAgentFilter() {
        var only = byId("client-agents-only");
        if (!tables.client || !only) return;
        if (only.checked) tables.client.setFilter(function (data) { return agentRank(data) > 0; });
        else tables.client.clearFilter();
    }
    on("client-agents-only", "change", applyAgentFilter);

    /** The drawer's own summary of the same thing, for the client being edited. */
    function renderAgentState() {
        var badge = byId("client-drawer-agent");
        var marked = field("is_agent") && field("is_agent").checked;
        if (badge) badge.hidden = !marked;
        var out = byId("cl-a2a-relations");
        if (!out) return;
        var info = editing && editing.id ? agentInfo(editing) : null;
        out.textContent = info && info.calls.length
            ? "It is currently allowed to call: " + info.calls.join(", ") + "."
            : "";
    }

    function integrateUrl(client) {
        return APP_ROOT + "/" + encodeURIComponent(client.tenant_id) +
            "/oauth2/integrate/" + encodeURIComponent(client.client_id);
    }

    // ------------------------------------------------------------ client form

    // Only on the console page; the provisioning page has no client editor.
    var drawer = byId("client-drawer");
    var backdrop = byId("client-drawer-backdrop");
    var editing = null;

    function field(id) { return byId("cl-" + id); }

    var TEXT_FIELDS = [
        "client_id", "client_name", "display", "name", "domain", "client_logo",
        "client_uri", "policy_uri", "tos_uri", "jwks_uri", "backchannel_logout_uri",
        "redirect_url", "logout_url", "redirect_relative"
    ];
    var NUMBER_FIELDS = [
        "access_token_lifetime_seconds", "id_token_lifetime_seconds",
        "refresh_token_lifetime_seconds", "authorization_code_lifetime_seconds", "expire_mins"
    ];
    var FLAG_FIELDS = ["is_active", "require_pkce", "require_par", "require_consent", "refresh_token_rotation",
        "backchannel_logout_session_required", "is_agent"];

    function openClient(client) {
        editing = client ? Object.assign({}, client) : {
            application_type: "web",
            token_endpoint_auth_method: "client_secret_basic",
            is_active: true,
            require_pkce: true,
            refresh_token_rotation: true,
            backchannel_logout_session_required: true,
            access_token_lifetime_seconds: 3600,
            id_token_lifetime_seconds: 3600,
            refresh_token_lifetime_seconds: 1209600,
            authorization_code_lifetime_seconds: 60,
            expire_mins: 480,
            tenant_id: TENANT_ID
        };

        document.getElementById("client-drawer-title").textContent =
            editing.id ? (editing.client_id || "Client") : "New client";

        var tenantSelect = field("tenant_id");
        tenantSelect.innerHTML = "";
        state.tenants.forEach(function (t) { tenantSelect.add(new Option(t.name || t.tenant_id, t.tenant_id)); });
        tenantSelect.value = editing.tenant_id || TENANT_ID;

        TEXT_FIELDS.forEach(function (f) { field(f).value = editing[f] || ""; });
        paintLogo(document.getElementById("cl-logo-preview"), editing.client_logo, "");
        NUMBER_FIELDS.forEach(function (f) { field(f).value = editing[f] != null ? editing[f] : ""; });
        FLAG_FIELDS.forEach(function (f) { field(f).checked = !!editing[f]; });
        field("application_type").value = editing.application_type || "web";
        field("token_endpoint_auth_method").value = editing.token_endpoint_auth_method || "client_secret_basic";
        // A page from before the field existed has no such element: the save then leaves it out,
        // and the server keeps what is stored.
        if (field("response_mode")) field("response_mode").value = editing.response_mode || "";

        field("redirect_uris").value = listOf(editing, "redirect_uris").join("\n");
        field("post_logout_redirect_uris").value = listOf(editing, "post_logout_redirect_uris").join("\n");
        field("contacts").value = listOf(editing, "contacts").join("\n");

        var grants = listOf(editing, "grant_types");
        checkboxes(field("grant_types"), GRANT_TYPES, grants.length ? grants : ["authorization_code", "refresh_token"]);
        var responses = listOf(editing, "response_types");
        checkboxes(field("response_types"), RESPONSE_TYPES, responses.length ? responses : ["code"]);
        var scopes = listOf(editing, "scopes");
        var box = field("scopes");
        box.dataset.clientOpen = "true";
        checkboxes(box, state.scopes.map(function (s) { return s.name; }),
            scopes.length ? scopes : ["openid", "profile", "email", "offline_access"]);

        var callers = field("a2a_callers");
        if (callers) {
            callers.innerHTML = "";
            listOf(editing, "a2a_callers").forEach(function (entry) { callers.appendChild(a2aRow(entry)); });
        }
        renderAgentState();

        document.getElementById("cl-secret-state").textContent = editing.has_client_secret
            ? "A secret is set. Regenerating replaces it immediately."
            : "No secret set.";
        var out = document.getElementById("cl-secret-value");
        out.hidden = true;
        out.innerHTML = "";
        document.getElementById("cl-secret-reset").disabled = !editing.id;
        document.getElementById("client-delete").disabled = !editing.id;
        document.getElementById("client-integrate").disabled = !editing.id;

        drawer.dataset.open = "true";
        backdrop.dataset.open = "true";
    }

    function closeClient() {
        drawer.dataset.open = "false";
        backdrop.dataset.open = "false";
        field("scopes").dataset.clientOpen = "false";
        editing = null;
    }

    function readClientForm() {
        var out = Object.assign({}, editing);
        out.tenant_id = field("tenant_id").value;
        TEXT_FIELDS.forEach(function (f) { out[f] = field(f).value.trim() || null; });
        NUMBER_FIELDS.forEach(function (f) {
            var raw = field(f).value;
            if (raw !== "") out[f] = parseInt(raw, 10);
        });
        FLAG_FIELDS.forEach(function (f) { out[f] = field(f).checked; });
        out.application_type = field("application_type").value;
        out.token_endpoint_auth_method = field("token_endpoint_auth_method").value;
        // "" is "the application decides"; leaving the property out would mean "unchanged".
        if (field("response_mode")) out.response_mode = field("response_mode").value;

        setList(out, "redirect_uris", lines(field("redirect_uris").value));
        setList(out, "post_logout_redirect_uris", lines(field("post_logout_redirect_uris").value));
        setList(out, "contacts", lines(field("contacts").value));
        setList(out, "grant_types", checkedValues(field("grant_types")));
        setList(out, "response_types", checkedValues(field("response_types")));
        setList(out, "scopes", checkedValues(field("scopes")));
        if (field("a2a_callers")) setList(out, "a2a_callers", readA2aCallers());

        // Navigation properties are not part of the payload; sending a populated `tenant`
        // makes the change tracker try to insert the tenant again.
        delete out.tenant;
        return out;
    }

    // ------------------------------------------------- agent-to-agent callers

    /** One row of the A2A caller list: which client, what it holds here, whether it may bring a user. */
    function a2aRow(entry) {
        entry = entry || {};
        var row = el('<div class="ark-a2a-row">' +
            '<select class="ark-a2a-client" aria-label="Calling client"></select>' +
            '<input type="text" class="ark-a2a-claims" aria-label="Claims the caller holds here" ' +
            'placeholder="claims, comma separated" autocomplete="off" spellcheck="false" />' +
            '<label class="ark-a2a-delegate"><input type="checkbox" /> may act for users</label>' +
            '<button type="button" class="ark-btn-ghost ark-btn-sm">Remove</button>' +
            "</div>");

        // Agents talk within a tenant, so only this tenant's other clients are offered. An id
        // that is listed but no longer exists stays visible, so removing it is a decision.
        var tenant = field("tenant_id").value;
        var own = field("client_id").value.trim();
        var others = state.clients.filter(function (c) {
            return c.tenant_id === tenant && c.client_id !== own;
        });
        var ids = others.map(function (c) { return c.client_id; });
        var agents = others.filter(function (c) { return c.is_agent === true; }).map(function (c) { return c.client_id; });
        if (entry.client_id && ids.indexOf(entry.client_id) < 0) ids.unshift(entry.client_id);

        var select = row.querySelector("select");
        select.add(new Option("choose a client…", ""));
        ids.forEach(function (id) { select.add(new Option(agents.indexOf(id) < 0 ? id : id + " \u00b7 agent", id)); });
        select.value = entry.client_id || "";
        row.querySelector(".ark-a2a-claims").value = (entry.claims || []).join(", ");
        row.querySelector("input[type=checkbox]").checked = !!entry.delegate_users;
        row.querySelector("button").addEventListener("click", function () { row.remove(); });
        return row;
    }

    function readA2aCallers() {
        return Array.prototype.slice.call(field("a2a_callers").querySelectorAll(".ark-a2a-row"))
            .map(function (row) {
                return {
                    client_id: row.querySelector("select").value,
                    claims: row.querySelector(".ark-a2a-claims").value.split(/[,\n]/)
                        .map(function (s) { return s.trim(); }).filter(Boolean),
                    delegate_users: row.querySelector("input[type=checkbox]").checked
                };
            })
            .filter(function (entry) { return !!entry.client_id; });
    }

    on("cl-a2a-add", "click", function () { field("a2a_callers").appendChild(a2aRow(null)); });
    on("cl-is_agent", "change", renderAgentState);

    on("client-add", "click", function () { openClient(null); });
    on("client-drawer-close", "click", closeClient);
    if (backdrop) backdrop.addEventListener("click", closeClient);
    document.addEventListener("keydown", function (e) {
        if (e.key === "Escape" && drawer && drawer.dataset.open === "true") closeClient();
    });

    on("client-save", "click", function () {
        var payload = readClientForm();
        if (!payload.client_id) { toast("w", "client_id is required", 4000); return; }
        if (!payload.tenant_id) { toast("w", "a tenant is required", 4000); return; }
        save(API + "/client/upsert", payload, "client saved").then(function (res) {
            editing = res.data || payload;
            return loadClients();
        }).then(function () {
            // Pick the saved record back up so the drawer holds the server's id.
            var match = state.clients.filter(function (c) {
                return c.tenant_id === payload.tenant_id && c.client_id === payload.client_id;
            })[0];
            if (match) openClient(match);
        }).catch(function () { });
    });

    on("client-delete", "click", function () {
        if (!editing || !editing.id) return;
        if (!confirm("Delete client '" + editing.client_id + "'? Applications using it will stop being able to sign in.")) return;
        save(API + "/client/delete", { id: editing.id, client_id: editing.client_id, tenant_id: editing.tenant_id }, "client deleted")
            .then(function () { closeClient(); return loadClients(); })
            .catch(function () { });
    });

    on("client-integrate", "click", function () {
        if (!editing || !editing.client_id) return;
        window.open(integrateUrl(editing), "_blank", "noopener");
    });

    on("cl-secret-reset", "click", function () {
        if (!editing || !editing.client_id) return;
        if (!confirm("Regenerate the secret for '" + editing.client_id + "'? The current one stops working immediately.")) return;
        save(API + "/client/secret/reset", { client_id: editing.client_id, tenant_id: editing.tenant_id })
            .then(function (res) {
                var out = document.getElementById("cl-secret-value");
                out.hidden = false;
                out.innerHTML = "";
                out.appendChild(el('<div class="ark-field"><label>client_secret (shown once)</label></div>'));
                var input = document.createElement("input");
                input.type = "text";
                input.readOnly = true;
                input.value = res.data.client_secret;
                input.addEventListener("focus", function () { input.select(); });
                out.appendChild(input);
                document.getElementById("cl-secret-state").textContent = "A secret is set. Regenerating replaces it immediately.";
                return loadClients();
            })
            .catch(function () { });
    });

    bindLogoField("cl");

    // ------------------------------------------------------------------ users

    function loadUsers() {
        return getJson(API + "/user/list").then(function (res) {
            state.users = res.data || [];

            if (byId("tbl_user") && !tables.user) {
                tables.user = new Tabulator("#tbl_user", {
                    data: state.users,
                    layout: "fitColumns",
                    columns: [
                        // The login identifier. It is stored in `email`, but it does not have to
                        // be an address — `admin` and the service accounts are usernames.
                        { title: "username / email", field: "email", editor: "input", widthGrow: 3 },
                        { title: "name", field: "name", editor: "input", widthGrow: 2 },
                        {
                            title: "type", field: "type", editor: "list", width: 110,
                            editorParams: { values: ["user", "service"] }
                        },
                        {
                            // Read-only here on purpose. Deactivating has to revoke the account's
                            // sessions and refresh tokens as well, or a signed-in browser carries
                            // on working — so it is done from the Activation panel, which calls
                            // the endpoint that does both.
                            title: "active", field: "is_active", width: 80, hozAlign: "center",
                            formatter: function (cell) {
                                return cell.getValue() === false
                                    ? '<span class="ark-badge ark-badge-warn">no</span>'
                                    : '<span class="ark-badge ark-badge-ok">yes</span>';
                            }
                        },
                        { title: "reset_mode", field: "reset_mode", editor: "tickCross", formatter: "tickCross", width: 110 },
                        { title: "emailed", field: "emailed", formatter: "tickCross", width: 95 },
                        { title: "at", field: "at", width: 165 },
                        actionColumn("Save", "", function (cell) {
                            var row = cell.getRow().getData();
                            if (!row.email) { toast("w", "a username or email is required", 4000); return; }
                            save(API + "/user/upsert", row, "user saved").then(loadUsers).catch(function () { });
                        }),
                        actionColumn("Set password", "", function (cell) {
                            var row = cell.getRow().getData();
                            if (!row.email) { toast("w", "a username or email is required", 4000); return; }
                            if (!passwordDialog) { toast("f", "password dialog unavailable", 4000); return; }
                            passwordDialog.open(row);
                        }, 135, function (row) { return (row.type || "user") !== "service"; }),
                        // A reset link needs both a mailbox and a host configured to use
                        // email-based password resets. The server enforces both too; not drawing
                        // the button avoids offering an action that cannot succeed here.
                        actionColumn("Reset password", "", function (cell) {
                            var row = cell.getRow().getData();
                            save(API + "/user/pw/reset/init", row).then(loadUsers).catch(function () { });
                        }, 150, function (row) { return usesEmailPasswordFlowFor(row.email, true); })
                    ]
                });
            } else if (tables.user) {
                tables.user.setData(state.users);
            }

            var options = state.users.map(function (u) {
                return { value: u.email, label: u.name ? u.name + " — " + u.email : u.email };
            });
            fillSelect("sel-user", options, "", "Select user");
            fillSelect("av-user_name", options, "", "Select an account");
            renderActivation();
        });
    }

    // ----------------------------------------------------------------- claims

    function loadClaims() {
        return getJson(API + "/claim/list").then(function (res) {
            state.claims = res.data || [];
            renderClaims();
        });
    }

    function renderClaims() {
        var host = byId("claim-list");
        if (!host) return;
        host.innerHTML = "";
        state.claims.forEach(function (claim) {
            var tag = el('<span class="tag" draggable="true"><span></span><button type="button" title="Delete claim">&times;</button></span>');
            tag.querySelector("span").textContent = claim.key;
            tag.addEventListener("dragstart", function (e) {
                e.dataTransfer.setData("text/plain", claim.key);
                e.dataTransfer.effectAllowed = "copy";
            });
            tag.querySelector("button").addEventListener("click", function () {
                if (!confirm("Delete claim '" + claim.key + "' from the catalogue?")) return;
                save(API + "/claim/delete", claim, "claim deleted").then(loadClaims).catch(function () { });
            });
            host.appendChild(tag);
        });
    }

    on("claim-new", "keypress", function (e) {
        if (e.key !== "Enter") return;
        var value = e.target.value.trim();
        if (!value) return;
        if (state.claims.some(function (c) { return c.key === value; })) {
            toast("w", "'" + value + "' is already in the catalogue", 3000);
            return;
        }
        save(API + "/claim/upsert", { key: value, display: value }, "claim added")
            .then(function () { e.target.value = ""; return loadClaims(); })
            .catch(function () { });
    });

    // ---------------------------------------------------------- access mapping

    function clientOptionsFor(tenantId) {
        // ArkUserClientClaim.client_id holds the client's surrogate id, not its client_id
        // string — that is what the token endpoint joins on when it resolves ark_claims.
        return state.clients
            .filter(function (c) { return c.tenant_id === tenantId; })
            .reduce(function (acc, c) {
                // Escaped here because both the list editor and the formatter below draw it as HTML.
                acc[c.id] = esc((c.client_name || c.display || c.client_id) + " (" + c.client_id + ")");
                return acc;
            }, {});
    }

    function claimsCell(cell) {
        var row = cell.getRow();
        var values = cell.getValue() || [];
        var box = el('<div class="ark-drop-cell"></div>');

        function redraw() {
            box.innerHTML = "";
            if (!values.length) box.appendChild(el('<span class="ark-drop-empty">drop claims here</span>'));
            values.forEach(function (claim, index) {
                var tag = el('<span class="tag"><span></span><button type="button">&times;</button></span>');
                tag.querySelector("span").textContent = claim;
                tag.querySelector("button").addEventListener("click", function () {
                    values.splice(index, 1);
                    row.update({ claims: values });
                    redraw();
                });
                box.appendChild(tag);
            });
        }

        box.addEventListener("dragover", function (e) { e.preventDefault(); box.classList.add("ark-drop-over"); });
        box.addEventListener("dragleave", function () { box.classList.remove("ark-drop-over"); });
        box.addEventListener("drop", function (e) {
            e.preventDefault();
            box.classList.remove("ark-drop-over");
            var claim = e.dataTransfer.getData("text/plain");
            if (!claim || values.indexOf(claim) > -1) return;
            values.push(claim);
            row.update({ claims: values });
            redraw();
        });

        redraw();
        return box;
    }

    function loadMapping() {
        if (!byId("tbl_mapping")) return Promise.resolve();
        var email = byId("sel-user").value;
        var tenantId = byId("sel-tenant").value;

        var build = function (data) {
            if (tables.mapping) {
                tables.mapping.setData(data);
                return;
            }
            tables.mapping = new Tabulator("#tbl_mapping", {
                data: data,
                height: "320px",
                layout: "fitColumns",
                columns: [
                    { title: "email", field: "email", widthGrow: 2 },
                    { title: "tenant", field: "tenant_id", widthGrow: 1 },
                    {
                        title: "client", field: "client_id", editor: "list", widthGrow: 2,
                        editorParams: function () {
                            return { values: clientOptionsFor(byId("sel-tenant").value) };
                        },
                        formatter: function (cell) {
                            var options = clientOptionsFor(cell.getRow().getData().tenant_id);
                            return options[cell.getValue()] || esc(cell.getValue() || "");
                        }
                    },
                    { title: "claims", field: "claims", widthGrow: 3, formatter: claimsCell },
                    actionColumn("Save", "", function (cell) {
                        var row = Object.assign({}, cell.getRow().getData());
                        if (!row.client_id) { toast("w", "pick a client first", 4000); return; }
                        setList(row, "claims", row.claims || []);
                        delete row.client;
                        delete row.tenant;
                        save(API + "/user/client/claims/upsert", row, "mapping saved")
                            .then(loadMapping).catch(function () { });
                    }),
                    actionColumn("Delete", "ark-btn-danger", function (cell) {
                        var row = cell.getRow().getData();
                        if (!row.id) { cell.getRow().delete(); return; }
                        save(API + "/user/client/claims/delete", row, "mapping deleted")
                            .then(function () { cell.getRow().delete(); }).catch(function () { });
                    }),
                    {
                        title: "", width: 165, hozAlign: "center", headerSort: false,
                        // Service accounts hold their long-lived token in place of a password;
                        // this reissues it.
                        formatter: function (cell) {
                            var row = cell.getRow().getData();
                            var isService = (row.claims || []).indexOf("service_role") > -1;
                            return isService ? '<button type="button" class="ark-btn-ghost">Regenerate token</button>' : "";
                        },
                        cellClick: function (e, cell) {
                            var row = cell.getRow().getData();
                            if ((row.claims || []).indexOf("service_role") < 0) return;
                            save(API + "/service/pw/reset", row).catch(function () { });
                        }
                    }
                ]
            });
        };

        if (!email || !tenantId) { build([]); return Promise.resolve(); }
        return getJson(API + "/user/list/client/claims/mapping/" +
            encodeURIComponent(email) + "/" + encodeURIComponent(tenantId))
            .then(function (res) { build(res.data || []); });
    }

    on("sel-user", "change", loadMapping);
    on("sel-tenant", "change", loadMapping);

    on("mapping-add", "click", function () {
        var email = byId("sel-user").value;
        var tenantId = byId("sel-tenant").value;
        if (!email || !tenantId) {
            toast("w", "select both a user and a tenant before adding a mapping", 4000);
            return;
        }
        if (!tables.mapping) { loadMapping().then(function () { tables.mapping.addRow({ email: email, tenant_id: tenantId, claims: [] }); }); return; }
        tables.mapping.addRow({ email: email, tenant_id: tenantId, claims: [] });
    });

    // ------------------------------------------------------------ provisioning

    /**
     * The provisioning panel.
     *
     * Registering an application is four operations in a fixed order — client, redirect URIs,
     * account, access mapping — and the mapping is the one that gets forgotten, because its
     * absence shows up on the sign-in page as "that username and password combination was not
     * recognised" rather than as anything about a missing mapping. This posts all four to
     * /provision/client as one call, and reports back which of them it actually had to do.
     */
    var provisionIdEdited = false;

    /** Mirrors ArkProvisioning.Slug on the server, so the box shows what will actually be used. */
    function slug(value) {
        return (value || "").trim().toLowerCase()
            .replace(/[^a-z0-9._-]+/g, "_")
            .replace(/^[_.\-]+|[_.\-]+$/g, "");
    }

    on("pv-client_id", "input", function (e) {
        // Once it has been typed in by hand, stop overwriting it.
        provisionIdEdited = e.target.value.trim().length > 0;
    });
    on("pv-client_name", "input", function (e) {
        if (provisionIdEdited) return;
        byId("pv-client_id").value = slug(e.target.value);
    });
    syncProvisionPasswordMode();

    /**
     * The provisioning request as the API would receive it, or null when the form does not yet
     * describe one it would accept.
     *
     * Shared with the curl preview on purpose: the command shown has to be the same call this
     * page makes, down to the defaults, or it is documentation of something else.
     */
    function provisionPayload() {
        if (!byId("pv-client_name")) return null;
        var clientName = byId("pv-client_name").value.trim();
        var userName = byId("pv-user_name").value.trim();
        if (!clientName || !userName) return null;

        return {
            tenant_id: byId("pv-tenant_id").value || TENANT_ID,
            client_name: clientName,
            client_id: byId("pv-client_id").value.trim() || null,
            client_logo: byId("pv-client_logo").value.trim() || null,
            application_type: byId("pv-application_type").value,
            redirect_uris: lines(byId("pv-redirect_uris").value),
            user_name: userName,
            user_display_name: byId("pv-user_display_name").value.trim() || null,
            claims: (byId("pv-claims").value || "")
                .split(",").map(function (c) { return c.trim(); }).filter(Boolean),
            send_activation_email: byId("pv-send_activation_email").checked
        };
    }

    function provisionResult(kind, heading, facts, links) {
        var host = byId("pv-result");
        if (!host) return;
        host.innerHTML = "";
        var title = document.createElement("h4");
        title.textContent = "Result";
        host.appendChild(title);

        var alert = el('<div class="ark-toast ark-toast-' + kind + '" style="margin-bottom:12px"></div>');
        alert.textContent = heading;
        host.appendChild(alert);

        if (facts && facts.length) {
            var list = el("<ul></ul>");
            facts.forEach(function (line) {
                var li = document.createElement("li");
                var text = document.createElement("span");
                text.textContent = line;
                li.appendChild(text);
                list.appendChild(li);
            });
            host.appendChild(list);
        }
        if (links && links.length) {
            var box = el('<div class="ark-result-links"></div>');
            links.forEach(function (link) {
                var a = document.createElement("a");
                a.className = "ark-btn ark-btn-ghost ark-btn-sm";
                a.href = link.href;
                a.target = "_blank";
                a.rel = "noopener";
                a.textContent = link.label;
                box.appendChild(a);
            });
            host.appendChild(box);
        }
    }

    on("pv-submit", "click", function () {
        var button = this;
        if (!byId("pv-client_name").value.trim()) { toast("w", "an application name is required", 4000); return; }
        if (!byId("pv-user_name").value.trim()) { toast("w", "a user name or email is required", 4000); return; }

        var payload = provisionPayload();

        button.disabled = true;
        save(API + "/provision/client", payload).then(function (res) {
            var d = res.data || {};
            var facts = [
                "Client " + d.client_id + " registered in tenant " + d.tenant_id + ".",
                d.user_created
                    ? (d.user_credential === "activation_email"
                        ? "Account " + d.user_name + " created; an activation link has been emailed."
                        : "Account " + d.user_name + " created on the configured default password.")
                    : "Existing account " + d.user_name + " reused.",
                d.mapping_created
                    ? "Access mapping added with: " + (d.claims || []).join(", ") + "."
                    : "That account was already mapped to this client; its claims were updated.",
                (d.redirect_uris || []).length
                    ? "Redirect URIs: " + d.redirect_uris.join(", ")
                    : "No redirect URI registered yet - add one before the first sign-in."
            ];
            provisionResult("s", res.msg, facts, [
                { label: "Setup page", href: d.setup_url },
                { label: "Discovery", href: d.discovery }
            ]);
            provisionIdEdited = false;
            byId("pv-client_name").value = "";
            byId("pv-client_id").value = "";
            byId("pv-redirect_uris").value = "";
            byId("pv-client_logo").value = "";
            paintLogo(byId("pv-logo-preview"), "", "");
            renderCurl();
            return loadClients().then(loadUsers).then(loadClaims);
        }).catch(function (err) {
            // The refusals worth acting on carry a code; anything else is reported as it came.
            var code = (err.payload && err.payload.code) || "";
            var hint = code === "client_exists"
                ? "Nothing was created. Pick a different name, or add the user to the existing client from the Access mapping panel."
                : code === "unknown_tenant"
                    ? "Create the tenant first, in the Tenants panel above."
                    : "";
            provisionResult("f", err.message, hint ? [hint] : null, null);
        }).then(function () { button.disabled = false; },
                function () { button.disabled = false; });
    });

    bindLogoField("pv");

    // -------------------------------------------------------------- activation

    /**
     * The activation panel: both switches side by side.
     *
     * "Why can this person not sign in" is one question with two possible answers — the account
     * is off, or the application is — and chasing it across two grids is how the wrong one gets
     * flipped. Deactivating goes through /activation/{client|user} rather than a plain upsert
     * because those endpoints also revoke the sessions and refresh tokens already handed out;
     * without that the switch would not take effect until they aged out.
     */
    function activationRow(item) {
        var row = el('<div class="ark-activation-row"><div class="ark-activation-main">' +
            '<div class="ark-activation-name"></div><div class="ark-activation-sub"></div></div></div>');
        row.dataset.active = item.active ? "true" : "false";
        row.querySelector(".ark-activation-name").textContent = item.name;
        row.querySelector(".ark-activation-sub").textContent = item.sub;

        var badge = el('<span class="ark-badge"></span>');
        badge.className = "ark-badge " + (item.active ? "ark-badge-ok" : "ark-badge-warn");
        badge.textContent = item.active ? "active" : "deactivated";
        row.appendChild(badge);

        var button = document.createElement("button");
        button.type = "button";
        button.className = item.active ? "ark-btn-danger ark-btn-sm" : "ark-btn-sm";
        button.textContent = item.active ? "Deactivate" : "Activate";
        button.addEventListener("click", function () {
            if (item.active && !confirm(item.confirm)) return;
            button.disabled = true;
            save(item.url, item.payload(!item.active))
                .then(item.reload)
                .catch(function () { button.disabled = false; });
        });
        row.appendChild(button);
        return row;
    }

    function renderActivation() {
        var clientHost = byId("act-clients");
        var userHost = byId("act-users");
        if (!clientHost || !userHost) return;

        var filter = ((byId("act-filter") || {}).value || "").toLowerCase().trim();
        var matches = function (haystack) { return !filter || haystack.toLowerCase().indexOf(filter) > -1; };

        clientHost.innerHTML = "";
        var clients = state.clients.filter(function (c) {
            return matches((c.client_name || "") + " " + (c.display || "") + " " + c.client_id + " " + c.tenant_id);
        });
        if (!clients.length) {
            clientHost.appendChild(el('<div class="ark-empty">No applications match.</div>'));
        } else {
            clients.forEach(function (c) {
                clientHost.appendChild(activationRow({
                    name: c.client_name || c.display || c.client_id,
                    sub: c.client_id + " · " + c.tenant_id,
                    active: c.is_active !== false,
                    url: API + "/activation/client",
                    confirm: "Deactivate '" + (c.client_name || c.client_id) + "'?\n\n" +
                        "Sign-ins to it are refused with a message naming the application, and the " +
                        "refresh tokens it already holds are revoked.",
                    payload: function (active) {
                        return { tenant_id: c.tenant_id, client_id: c.client_id, is_active: active };
                    },
                    reload: loadClients
                }));
            });
        }

        userHost.innerHTML = "";
        var users = state.users.filter(function (u) {
            return matches((u.name || "") + " " + u.email + " " + (u.type || ""));
        });
        if (!users.length) {
            userHost.appendChild(el('<div class="ark-empty">No accounts match.</div>'));
        } else {
            users.forEach(function (u) {
                userHost.appendChild(activationRow({
                    name: u.name || u.email,
                    sub: u.email + (u.type && u.type !== "user" ? " · " + u.type : ""),
                    active: u.is_active !== false,
                    url: API + "/activation/user",
                    confirm: "Deactivate '" + u.email + "'?\n\n" +
                        "They are signed out everywhere, their refresh tokens are revoked, and the " +
                        "sign-in page tells them the account is deactivated.",
                    payload: function (active) { return { user_name: u.email, is_active: active }; },
                    reload: loadUsers
                }));
            });
        }
    }

    on("act-filter", "input", renderActivation);

    // ------------------------------------------------- activation, as a request

    /**
     * The activation panel's form: the endpoint's own body, as three fields.
     *
     * The two lists below it flip one row at a time and are the fastest way to answer "why can
     * this person not sign in". This is the same operation stated as a request — which is what
     * the curl block downstream turns into a command, and what an onboarding script would send.
     */
    function activationLevel() {
        return ((byId("av-target") || {}).value === "user") ? "user" : "client";
    }

    /** null until the form describes a request the endpoint would accept. */
    function activationRequest() {
        if (!byId("av-target")) return null;
        var level = activationLevel();
        var isActive = byId("av-is_active").value === "true";
        var reason = (byId("av-reason").value || "").trim();

        var body;
        if (level === "user") {
            var user = byId("av-user_name").value;
            if (!user) return null;
            body = { user_name: user, is_active: isActive };
        } else {
            var clientId = byId("av-client_id").value;
            if (!clientId) return null;
            body = {
                tenant_id: byId("av-tenant_id").value || TENANT_ID,
                client_id: clientId,
                is_active: isActive
            };
        }
        if (reason) body.reason = reason;

        return {
            level: level,
            path: "/activation/" + level,
            body: body,
            subject: level === "user" ? body.user_name : body.client_id
        };
    }

    /** Keeps the two target pickers in step with the tenant and with the loaded data. */
    function renderActivationTargets() {
        if (!byId("av-client_id")) return;
        var tenantId = byId("av-tenant_id").value || TENANT_ID;
        fillSelect("av-client_id", state.clients
            .filter(function (c) { return c.tenant_id === tenantId; })
            .map(function (c) {
                return {
                    value: c.client_id,
                    label: (c.client_name || c.display || c.client_id) +
                        (c.is_active === false ? " — deactivated" : "")
                };
            }), "", "Select an application");
    }

    // Only the level being switched is asked for. Both fields visible at once reads as though
    // one request could do both, which is two endpoints and two different revocations.
    function renderActivationLevel() {
        if (!byId("av-target")) return;
        var user = activationLevel() === "user";
        byId("av-user-field").hidden = !user;
        byId("av-client-field").hidden = user;
        byId("av-tenant-field").hidden = user;
    }

    on("av-target", "change", function () { renderActivationLevel(); renderCurl(); });
    on("av-tenant_id", "change", function () { renderActivationTargets(); renderCurl(); });
    renderActivationLevel();

    on("av-submit", "click", function () {
        var request = activationRequest();
        if (!request) {
            toast("w", "pick the application or the account to switch", 4000);
            return;
        }
        if (!request.body.is_active && !confirm(
            "Deactivate '" + request.subject + "'?\n\n" +
            (request.level === "user"
                ? "They are signed out everywhere, their refresh tokens are revoked, and the sign-in page tells them the account is deactivated."
                : "Sign-ins to it are refused with a message naming the application, and the refresh tokens it already holds are revoked."))) return;

        var button = this;
        button.disabled = true;
        save(API + request.path, request.body)
            .then(function () { return loadClients().then(loadUsers); })
            .catch(function () { })
            .then(function () { button.disabled = false; }, function () { button.disabled = false; });
    });

    // -------------------------------------------------------------- curl preview

    /**
     * The two requests above, as a command that can be pasted into a shell.
     *
     * It appears by itself as soon as either form holds a request the API would accept, and
     * carries the values that are in the forms at that moment — the point being that provisioning
     * is meant to be driven by another system, and the console is the only place that knows what
     * a valid body for this deployment looks like.
     *
     * The credential is the one thing it cannot read off the page. The console's own session is
     * an HttpOnly cookie — unreadable from script, deliberately — so the command authenticates
     * the way a script would instead: client_credentials against the machine client seeded beside
     * the console. That secret is stored only as a PBKDF2 hash, so the button that mints a new
     * one is the single moment its value can be put into the command; until then the placeholder
     * stays in, rather than the command looking complete and failing with invalid_client.
     */
    var TOKEN_ENDPOINT = root.dataset.tokenEndpoint || "";
    var API_ROOT = root.dataset.apiRoot || "";
    var MACHINE_HAS_SECRET = root.dataset.machineHasSecret === "true";
    // The machine client's secret comes from ark_oauth_server:Management:MachineClientSecret;
    // the server refuses to regenerate it, since the next restart would put the configured one back.
    var MACHINE_SECRET_MANAGED = root.dataset.machineSecretManaged === "true";
    var SECRET_PLACEHOLDER = "<client secret>";

    function isManagedMachineClient(clientId) {
        return MACHINE_SECRET_MANAGED && clientId === (root.dataset.machineClient || "");
    }

    /** Single-quotes a value for a POSIX shell, including values that contain a quote. */
    function shellQuote(value) {
        return "'" + String(value == null ? "" : value).replace(/'/g, "'\\''") + "'";
    }

    function tokenCommand(step) {
        var clientId = (byId("cu-client_id").value || "").trim();
        var secret = (byId("cu-client_secret").value || "").trim() || SECRET_PLACEHOLDER;
        return [
            "# " + step + ". an access token for the management API",
            "TOKEN=$(curl -s -X POST " + TOKEN_ENDPOINT + " \\",
            "  -d 'grant_type=client_credentials' \\",
            "  -d " + shellQuote("client_id=" + clientId) + " \\",
            "  -d " + shellQuote("client_secret=" + secret) + " \\",
            "  | jq -r .access_token)"
        ].join("\n");
    }

    function postCommand(step, title, path, body) {
        return [
            "# " + step + ". " + title,
            "curl -s -X POST " + API_ROOT + path + " \\",
            '  -H "Authorization: Bearer $TOKEN" \\',
            "  -H 'Content-Type: application/json' \\",
            "  -d " + shellQuote(JSON.stringify(body, null, 2))
        ].join("\n");
    }

    function renderCurl() {
        var panel = byId("cu-panel");
        if (!panel) return;

        var provision = provisionPayload();
        var activation = activationRequest();
        if (!provision && !activation) {
            panel.hidden = true;
            return;
        }

        var step = 0;
        var blocks = [tokenCommand(++step)];
        if (provision) {
            blocks.push(postCommand(++step,
                "register '" + provision.client_name + "', create or reuse " + provision.user_name +
                ", and map the two together",
                "/provision/client", provision));
        }
        if (activation) {
            blocks.push(postCommand(++step,
                (activation.body.is_active ? "reactivate " : "deactivate ") + activation.subject,
                activation.path, activation.body));
        }

        byId("cu-out").textContent = blocks.join("\n\n");
        byId("cu-note").textContent = (byId("cu-client_secret").value || "").trim()
            ? "The secret above is in the command. It is not stored anywhere readable, so this page is the only place it exists — copy the command before leaving."
            : isManagedMachineClient((byId("cu-client_id").value || "").trim())
                ? "This client's secret is set by ark_oauth_server:Management:MachineClientSecret in the server's configuration. Paste it in, or have the pipeline read it from wherever that setting is kept."
            : MACHINE_HAS_SECRET
                ? "The command carries a placeholder for the secret. Generate one above to have it filled in, or paste the value you kept."
                : "This client has no secret yet, so the token request will be refused until one is generated above.";
        panel.hidden = false;
    }

    on("cu-secret-reset", "click", function () {
        var clientId = (byId("cu-client_id").value || "").trim();
        if (!clientId) { toast("w", "name the client the script should authenticate as", 4000); return; }
        if (isManagedMachineClient(clientId)) {
            toast("w", "this secret is set by ark_oauth_server:Management:MachineClientSecret - rotate it by changing that setting", 6000);
            return;
        }
        var known = state.clients.filter(function (c) { return c.client_id === clientId; })[0];
        if (!confirm("Generate a new secret for '" + clientId + "'?\n\nThe current one stops working immediately.")) return;

        save(API + "/client/secret/reset", {
            client_id: clientId,
            tenant_id: (known && known.tenant_id) || TENANT_ID
        }).then(function (res) {
            byId("cu-client_secret").value = (res.data || {}).client_secret || "";
            renderCurl();
        }).catch(function () { });
    });

    /** Copies what an element says; `what` names it in the toast. */
    function copyFrom(element, what) {
        var text = element.textContent;
        if (!text) return;
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(
                function () { toast("s", what + " copied", 2500); },
                function () { toast("f", "the browser refused clipboard access - select and copy it by hand", 5000); });
            return;
        }
        // No clipboard API without a secure context; selecting it is the next best thing.
        var range = document.createRange();
        range.selectNodeContents(element);
        var selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        toast("w", "this browser exposes no clipboard here - the " + what + " is selected, copy it", 5000);
    }

    on("cu-copy", "click", function () { copyFrom(byId("cu-out"), "command"); });

    // Every field on the page feeds one of the two requests, so the preview follows the whole
    // form rather than a list of ids that would have to be kept in step with the markup.
    if (byId("cu-panel")) {
        byId("cu-client_id").value = root.dataset.machineClient || "";
        root.addEventListener("input", renderCurl);
        root.addEventListener("change", renderCurl);
    }

    // -------------------------------------------------------------- new rows

    on("tenant-add", "click", function () {
        tables.tenant.addRow({ expire_mins: 480 });
    });
    on("user-add", "click", function () {
        tables.user.addRow({ type: "user" });
    });
    on("scope-add", "click", function () {
        tables.scope.addRow({ claims: [], require_consent: true, is_default: false, is_protocol: false });
    });

    // ------------------------------------------------------- data: export / import / reset

    /*
     * The data page (/{tenant}/admin/data). The page decides nothing: the server works out what
     * each import mode would do and why, and this draws it. Everything that comes out of an
     * import file is somebody else's text, so it reaches the page through textContent only —
     * never through el() or innerHTML.
     */
    var OPERATOR_TENANT = root.dataset.operatorTenant || "";
    var SIGN_OUT_URL = root.dataset.signOutUrl || "";
    var MODE_TEXT = {
        replace: {
            title: "Replace",
            text: "Empty this server, then load the file exactly as exported. Use it to restore a backup or move a server."
        },
        merge_skip: {
            title: "Merge — keep what is here",
            text: "Add everything that is missing. A record that already exists here is left exactly as it is."
        },
        merge_overwrite: {
            title: "Merge — take the file's version",
            text: "Add everything that is missing, and update records that already exist here to the file's values."
        }
    };
    var ACTION_TEXT = {
        insert: "insert", update: "update", unchanged: "unchanged", skip_existing: "skip",
        excluded: "excluded", not_selected: "not selected", adjusted: "adjusted"
    };
    var ACTION_ORDER = ["insert", "update", "unchanged", "skip_existing", "excluded", "not_selected"];

    function node(tag, cls, text) {
        var e = document.createElement(tag);
        if (cls) e.className = cls;
        if (text !== undefined && text !== null) e.textContent = text;
        return e;
    }

    function downloadBlob(blob, name) {
        var url = URL.createObjectURL(blob);
        var a = document.createElement("a");
        a.href = url;
        a.download = name;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
    }

    /** The export panel's choices, or null (with a toast) when the passphrases do not agree. */
    function exportBody() {
        var p1 = byId("ex-passphrase") ? byId("ex-passphrase").value : "";
        var p2 = byId("ex-passphrase2") ? byId("ex-passphrase2").value : "";
        if (p1 !== p2) { toast("w", "the two passphrases do not match", 4000); return null; }
        return {
            passphrase: p1 || null,
            include_setting_secrets: !!(byId("ex-secrets") && byId("ex-secrets").checked)
        };
    }

    /** Export answers with the file itself, not JSON, so it is fetched as a blob. */
    function exportFile(body) {
        return fetch(API + "/data/export", {
            method: "POST",
            body: JSON.stringify(body || {}),
            headers: { Accept: "application/json", "Content-Type": "application/json" }
        }).then(function (r) {
            if (!r.ok) {
                return r.text().then(function (text) {
                    var payload = null;
                    try { payload = JSON.parse(text); } catch (e) { payload = null; }
                    throw new Error((payload && payload.msg) || (r.status + " " + r.statusText));
                });
            }
            var disposition = r.headers.get("Content-Disposition") || "";
            var match = /filename\*=UTF-8''([^;]+)/i.exec(disposition) || /filename="?([^";]+)"?/i.exec(disposition);
            var name = match ? decodeURIComponent(match[1]) : "ark-idp-export.json";
            return r.blob().then(function (blob) { downloadBlob(blob, name); return name; });
        });
    }

    /** The backup the import and reset panels take first, with the export panel's passphrase. */
    function backupFirst(checkboxId) {
        var box = byId(checkboxId);
        if (!box || !box.checked) return Promise.resolve();
        var body = exportBody();
        if (!body) return Promise.reject(Object.assign(new Error("fix the export passphrase first"), { reported: true }));
        return exportFile(body).then(function (name) { toast("s", "backup downloaded: " + name, 4000); });
    }

    var dataSummary = null;

    function loadDataSummary() {
        return getJson(API + "/data/summary").then(function (res) {
            dataSummary = res.data || {};
            renderCounts(dataSummary);
            renderSeedProblem();
            return dataSummary;
        });
    }

    function renderCounts(d) {
        var host = byId("dt-counts");
        if (!host) return;
        host.textContent = "";
        var counts = d.counts || {};
        Object.keys(d.categories || {}).forEach(function (cat) {
            var tables = d.categories[cat] || [];
            if (!tables.length) return;
            var box = node("div", "ark-data-cat");
            var total = tables.reduce(function (n, t) { return n + (counts[t] || 0); }, 0);
            var head = node("h4", null, cat + " ");
            head.appendChild(node("span", "ark-hint", total + " rows"));
            box.appendChild(head);
            var dl = node("dl", "ark-kv");
            tables.forEach(function (t) {
                dl.appendChild(node("dt", null, t));
                dl.appendChild(node("dd", null, String(counts[t] || 0)));
            });
            box.appendChild(dl);
            host.appendChild(box);
        });
    }

    on("dt-refresh", "click", function () {
        loadDataSummary().catch(function (err) { toast("f", err.message, 6000); });
    });

    on("ex-submit", "click", function () {
        var button = this;
        var body = exportBody();
        if (!body) return;
        if (!body.passphrase && !window.confirm("Export without a passphrase? The file will hold every private key and password hash in plain text.")) return;
        button.disabled = true;
        exportFile(body)
            .then(function (name) { toast("s", "downloaded " + name, 4000); })
            .catch(function (err) { toast("f", err.message, 6000); })
            .then(function () { button.disabled = false; });
    });

    // ---------------------------------------------------------------- import

    var importState = { file: null, analysis: null, mode: null, filter: "notable" };

    function includeList() {
        var host = byId("im-include");
        if (!host) return null;
        return Array.prototype.slice.call(host.querySelectorAll("input[type=checkbox]"))
            .filter(function (i) { return i.checked; })
            .map(function (i) { return i.value; });
    }

    function resetAnalysis() {
        importState.analysis = null;
        importState.mode = null;
        var host = byId("im-analysis");
        if (host) { host.hidden = true; host.textContent = ""; }
    }

    on("im-file", "change", function () {
        var chosen = this.files && this.files[0];
        importState.file = null;
        resetAnalysis();
        byId("im-analyse").disabled = true;
        byId("im-modified-field").hidden = true;
        byId("im-allow-modified").checked = false;
        var note = byId("im-file-note");
        if (!chosen) return;
        chosen.text().then(function (text) {
            var json;
            try { json = JSON.parse(text); } catch (e) {
                note.textContent = "That file is not JSON, so it is not an Ark export.";
                return;
            }
            importState.file = json;
            var m = (json && json.manifest) || {};
            byId("im-passphrase-field").hidden = !(json && json.payload);
            note.textContent = (json && json.format === "ark-idp-export")
                ? "Exported " + (m.exported_at || "at an unknown time") + " from " + (m.base_url || "an unknown server")
                  + " (" + (m.package_version || "unknown version") + ")" + (json.payload ? ", encrypted." : ".")
                : "This does not look like an Ark export; the analysis will say why.";
            byId("im-analyse").disabled = false;
        });
    });

    ["im-passphrase", "im-allow-modified"].forEach(function (id) { on(id, "change", resetAnalysis); });
    var includeHost = byId("im-include");
    if (includeHost) includeHost.addEventListener("change", resetAnalysis);

    function importBody(extra) {
        var body = {
            file: importState.file,
            passphrase: (byId("im-passphrase") && byId("im-passphrase").value) || null,
            include: includeList(),
            allow_modified: !!(byId("im-allow-modified") && byId("im-allow-modified").checked)
        };
        Object.keys(extra || {}).forEach(function (k) { body[k] = extra[k]; });
        return body;
    }

    on("im-analyse", "click", function () {
        var button = this;
        if (!importState.file) { toast("w", "choose an export file first", 4000); return; }
        button.disabled = true;
        postJson(API + "/data/import/analyze", importBody())
            .then(function (res) {
                importState.analysis = res.data;
                importState.mode = res.data.recommended_mode || null;
                importState.filter = "notable";
                renderAnalysis();
            })
            .catch(function (err) { toast("f", err.message, 7000); })
            .then(function () { button.disabled = false; });
    });

    function issueList(cls, issues) {
        var box = node("div", "ark-alert " + cls);
        var ul = node("ul", "ark-list");
        issues.forEach(function (i) {
            var li = node("li");
            li.appendChild(node("code", null, i.code));
            li.appendChild(document.createTextNode(" " + i.msg));
            ul.appendChild(li);
        });
        box.appendChild(ul);
        return box;
    }

    function countsLine(summary, deletes) {
        var parts = [];
        ["insert", "update", "unchanged", "skip_existing", "excluded", "adjusted"].forEach(function (a) {
            if (summary && summary[a]) parts.push(summary[a] + " " + ACTION_TEXT[a]);
        });
        var removed = 0;
        Object.keys(deletes || {}).forEach(function (k) { removed += deletes[k]; });
        if (removed) parts.unshift(removed + " deleted here first");
        return parts.length ? parts.join(" · ") : "nothing to load";
    }

    function renderAnalysis() {
        var a = importState.analysis;
        var host = byId("im-analysis");
        if (!a || !host) return;
        host.hidden = false;
        host.textContent = "";

        var f = a.file || {};
        var facts = node("dl", "ark-kv ark-import-file");
        [
            ["Exported", (f.exported_at || "?") + (f.exported_by ? " by " + f.exported_by : "")],
            ["From", (f.base_url || "?") + " — tenant " + (f.operator_tenant || "?")],
            ["Release", (f.package_version || "?") + ", " + (f.provider || "?") + ", format " + f.format_version],
            ["Integrity", f.checksum_ok === true ? "checksum verified" : f.checksum_ok === false ? "checksum does not match - edited after export" : "no checksum"],
            ["Settings", f.settings_secrets_redacted ? "exported with secrets redacted" : "exported with secrets"]
        ].forEach(function (pair) {
            facts.appendChild(node("dt", null, pair[0]));
            facts.appendChild(node("dd", null, pair[1]));
        });
        host.appendChild(facts);

        var codes = (a.blockers || []).map(function (b) { return b.code; });
        byId("im-modified-field").hidden = !(codes.indexOf("checksum_mismatch") >= 0 || byId("im-allow-modified").checked);
        if (codes.some(function (c) { return c.indexOf("passphrase") === 0; })) byId("im-passphrase-field").hidden = false;

        if ((a.blockers || []).length) {
            host.appendChild(node("h4", null, "This file cannot be imported"));
            host.appendChild(issueList("", a.blockers));
            return;
        }
        if ((a.warnings || []).length) host.appendChild(issueList("ark-alert-warn", a.warnings));

        if (a.recommended_mode) {
            var rec = node("p", "ark-import-rec");
            rec.appendChild(node("strong", null, "Recommended: " + MODE_TEXT[a.recommended_mode].title + ". "));
            rec.appendChild(document.createTextNode(a.recommendation || ""));
            host.appendChild(rec);
        }

        var modes = node("div", "ark-modes");
        ["merge_skip", "merge_overwrite", "replace"].forEach(function (mode) {
            var plan = a.modes[mode];
            if (!plan) return;
            var allowed = mode !== "replace" || root.dataset.allowReplace === "true";
            var card = node("label", "ark-mode");
            card.dataset.selected = String(importState.mode === mode);
            card.dataset.possible = String(plan.possible && allowed);
            var radio = node("input");
            radio.type = "radio";
            radio.name = "im-mode";
            radio.value = mode;
            radio.checked = importState.mode === mode;
            radio.disabled = !(plan.possible && allowed);
            radio.addEventListener("change", function () {
                importState.mode = mode;
                importState.filter = "notable";
                renderAnalysis();
            });
            card.appendChild(radio);
            var body = node("div", "ark-mode-body");
            var title = node("div", "ark-mode-title", MODE_TEXT[mode].title + " ");
            if (a.recommended_mode === mode) title.appendChild(node("span", "ark-badge ark-badge-ok", "recommended"));
            if (!(plan.possible && allowed)) title.appendChild(node("span", "ark-badge ark-badge-warn", "not possible"));
            body.appendChild(title);
            body.appendChild(node("div", "ark-mode-text", MODE_TEXT[mode].text));
            body.appendChild(node("div", "ark-mode-counts", countsLine(plan.summary, plan.deletes)));
            (plan.blockers || []).forEach(function (b) { body.appendChild(node("div", "ark-mode-blocker", b.msg)); });
            (plan.warnings || []).forEach(function (w) {
                var line = node("div", "ark-mode-warning");
                line.appendChild(node("code", null, w.code));
                line.appendChild(document.createTextNode(" " + w.msg));
                body.appendChild(line);
            });
            if (!allowed) body.appendChild(node("div", "ark-mode-blocker", "switched off by ark_oauth_server:Admin:DataTools:AllowReplace."));
            card.appendChild(body);
            modes.appendChild(card);
        });
        host.appendChild(modes);

        var plan = importState.mode && a.modes[importState.mode];
        if (plan) {
            host.appendChild(planTables(plan));
            host.appendChild(planRecords(plan));
        }
        host.appendChild(settingsDiff(a));
        if (plan && plan.possible) host.appendChild(applyBox(plan));
    }

    function planTables(plan) {
        var wrap = node("div", "ark-table-wrap");
        var table = node("table", "ark-table");
        var head = node("tr");
        head.appendChild(node("th", null, "table"));
        ACTION_ORDER.forEach(function (a) { head.appendChild(node("th", "ark-num", ACTION_TEXT[a])); });
        if (plan.mode === "replace") head.appendChild(node("th", "ark-num", "deleted first"));
        var thead = node("thead");
        thead.appendChild(head);
        table.appendChild(thead);
        var tbody = node("tbody");
        var names = Object.keys(plan.tables || {});
        Object.keys(plan.deletes || {}).forEach(function (t) { if (names.indexOf(t) < 0) names.push(t); });
        names.forEach(function (t) {
            var counts = plan.tables[t] || {};
            var tr = node("tr");
            tr.appendChild(node("td", null, t));
            ACTION_ORDER.forEach(function (a) {
                var td = node("td", "ark-num", counts[a] ? String(counts[a]) : "·");
                if (a === "excluded" && counts[a]) td.className += " ark-num-bad";
                tr.appendChild(td);
            });
            if (plan.mode === "replace") tr.appendChild(node("td", "ark-num", String((plan.deletes || {})[t] || 0)));
            tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        wrap.appendChild(table);
        return wrap;
    }

    function planRecords(plan) {
        var box = node("div", "ark-import-records");
        var bar = node("div", "ark-activation-head");
        bar.appendChild(node("h4", null, "Records that need a look"));
        bar.appendChild(node("span", "ark-spacer"));
        var select = node("select");
        [["notable", "all of them"], ["excluded", "excluded"], ["skip_existing", "skipped"], ["update", "updated"], ["adjusted", "adjusted"]]
            .forEach(function (o) { select.add(new Option(o[1], o[0])); });
        select.value = importState.filter;
        select.setAttribute("aria-label", "Filter records");
        select.addEventListener("change", function () { importState.filter = select.value; renderAnalysis(); });
        bar.appendChild(select);
        box.appendChild(bar);

        var rows = (plan.records || []).filter(function (r) {
            if (importState.filter === "notable") return true;
            if (importState.filter === "adjusted") return (r.adjustments || []).length > 0;
            return r.action === importState.filter;
        });
        if (!rows.length) {
            box.appendChild(node("p", "ark-empty", "None — every row is a plain insert or already identical here."));
            return box;
        }
        var wrap = node("div", "ark-table-wrap");
        var table = node("table", "ark-table");
        var head = node("tr");
        ["table", "record", "action", "why"].forEach(function (h) { head.appendChild(node("th", null, h)); });
        var thead = node("thead");
        thead.appendChild(head);
        table.appendChild(thead);
        var tbody = node("tbody");
        rows.forEach(function (r) {
            var tr = node("tr");
            tr.dataset.action = r.action;
            tr.appendChild(node("td", null, r.table));
            tr.appendChild(node("td", "ark-mono", r.key));
            var act = node("td");
            act.appendChild(node("span", "ark-badge " + (r.action === "excluded" ? "ark-badge-warn" : r.action === "update" ? "ark-badge-ok" : "ark-badge-off"), ACTION_TEXT[r.action] || r.action));
            tr.appendChild(act);
            var why = node("td");
            if (r.reason) why.appendChild(node("code", null, r.reason));
            if (r.detail) why.appendChild(document.createTextNode(" " + r.detail));
            (r.adjustments || []).forEach(function (adj) { why.appendChild(node("div", "ark-note", "↳ " + adj)); });
            tr.appendChild(why);
            tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        wrap.appendChild(table);
        box.appendChild(wrap);
        if (plan.records_truncated) box.appendChild(node("p", "ark-note", plan.records_truncated + " more not listed; the counts above include them."));
        return box;
    }

    function settingsDiff(a) {
        var details = node("details", "ark-import-settings");
        var diffs = a.settings || [];
        details.appendChild(node("summary", null, "App settings — " + (diffs.length
            ? diffs.length + " differ from this server's, " + a.settings_same + " match"
            : "all " + a.settings_same + " match this server's")));
        details.appendChild(node("p", "ark-note",
            "Never applied by an import: configuration belongs to the host (appsettings, environment, a secret store), and the connection string in the file points at the database being imported from. Change these by hand where you need to."));
        if (a.settings_file) {
            var get = node("button", "ark-btn-ghost ark-btn-sm", "Download the file's settings as appsettings.json");
            get.type = "button";
            get.addEventListener("click", function () {
                downloadBlob(new Blob([JSON.stringify(a.settings_file, null, 2)], { type: "application/json" }),
                    "appsettings.imported.json");
            });
            var bar = node("div", "ark-note");
            bar.appendChild(get);
            bar.appendChild(document.createTextNode(a.file && a.file.settings_secrets_redacted
                ? " Secrets were redacted at export - fill in the <<redacted>> values before using it."
                : " Contains the secrets as exported - keep it out of source control."));
            details.appendChild(bar);
        }
        if (!diffs.length) return details;
        var wrap = node("div", "ark-table-wrap");
        var table = node("table", "ark-table");
        var head = node("tr");
        ["setting", "here", "in the file", ""].forEach(function (h) { head.appendChild(node("th", null, h)); });
        var thead = node("thead");
        thead.appendChild(head);
        table.appendChild(thead);
        var tbody = node("tbody");
        diffs.forEach(function (d) {
            var tr = node("tr");
            tr.appendChild(node("td", "ark-mono", d.key));
            tr.appendChild(node("td", "ark-mono", d.here == null ? "—" : d.here));
            tr.appendChild(node("td", "ark-mono", d.in_file == null ? "—" : d.in_file));
            tr.appendChild(node("td", null, d.status.replace(/_/g, " ")));
            tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        wrap.appendChild(table);
        details.appendChild(wrap);
        return details;
    }

    function applyBox(plan) {
        var box = node("div", "ark-import-apply");
        if (plan.mode === "replace") {
            var field = node("div", "ark-field");
            var label = node("label", null, "Type " + OPERATOR_TENANT + " to confirm replacing everything on this server");
            label.htmlFor = "im-confirm";
            var input = node("input");
            input.type = "text";
            input.id = "im-confirm";
            input.autocomplete = "off";
            input.spellcheck = false;
            field.appendChild(label);
            field.appendChild(input);
            box.appendChild(field);
        }
        var check = node("div", "ark-check");
        var cb = node("input");
        cb.type = "checkbox";
        cb.id = "im-backup";
        cb.checked = true;
        var cbl = node("label", null, "Download an export of this server first (uses the export panel's passphrase)");
        cbl.htmlFor = "im-backup";
        check.appendChild(cb);
        check.appendChild(cbl);
        box.appendChild(check);

        var actions = node("div", "ark-provision-actions");
        var button = node("button", plan.mode === "replace" ? "ark-btn-danger-solid" : null, "Import — " + MODE_TEXT[plan.mode].title);
        button.type = "button";
        button.addEventListener("click", function () { applyImport(button); });
        actions.appendChild(button);
        actions.appendChild(node("span", "ark-note", countsLine(plan.summary, plan.deletes)));
        box.appendChild(actions);
        box.appendChild(node("div", null)).id = "im-result";
        return box;
    }

    function applyImport(button) {
        var a = importState.analysis;
        var mode = importState.mode;
        var plan = a && a.modes[mode];
        if (!plan) return;
        var confirmValue = mode === "replace" ? (byId("im-confirm").value || "").trim() : null;
        if (mode === "replace" && confirmValue !== OPERATOR_TENANT) {
            toast("w", "type " + OPERATOR_TENANT + " to confirm a replace", 5000);
            return;
        }
        button.disabled = true;
        backupFirst("im-backup")
            .then(function () {
                return postJson(API + "/data/import/apply", importBody({ mode: mode, plan_hash: plan.plan_hash, confirm: confirmValue }));
            })
            .then(function (res) {
                toast("s", res.msg || "imported", 5000);
                renderOutcome(byId("im-result"), res.msg, res.data && res.data.follow_up, mode === "replace");
                importState.analysis = null;
                return loadDataSummary();
            })
            .catch(function (err) {
                if (!err.reported) toast("f", err.message, 8000);
                if (err.payload && err.payload.code === "plan_changed") resetAnalysis();
                button.disabled = false;
            });
    }

    function renderOutcome(host, heading, followUp, offerSignOut) {
        if (!host) return;
        host.textContent = "";
        host.className = "ark-provision-result ark-outcome";
        host.appendChild(node("h4", null, "Result"));
        host.appendChild(node("div", "ark-toast ark-toast-s ark-outcome-head", heading || "done"));
        var ul = node("ul");
        (followUp || []).forEach(function (line) {
            var li = node("li");
            li.appendChild(node("span", null, line));
            ul.appendChild(li);
        });
        host.appendChild(ul);
        if (offerSignOut && SIGN_OUT_URL) {
            var a = node("a", "ark-btn", "Sign out now");
            a.href = SIGN_OUT_URL;
            host.appendChild(a);
        }
    }

    // ----------------------------------------------------------------- reset

    function renderSeedProblem() {
        var box = byId("rs-seed-problem");
        if (!box) return;
        var problem = dataSummary && dataSummary.seed_problem;
        box.hidden = !problem;
        box.textContent = problem ? "A reset cannot run: " + problem : "";
        syncResetButton();
    }

    function syncResetButton() {
        var button = byId("rs-submit");
        if (!button) return;
        var typed = (byId("rs-confirm").value || "").trim();
        button.disabled = typed !== OPERATOR_TENANT || !!(dataSummary && dataSummary.seed_problem);
    }

    on("rs-confirm", "input", syncResetButton);

    on("rs-submit", "click", function () {
        var button = this;
        var typed = (byId("rs-confirm").value || "").trim();
        if (typed !== OPERATOR_TENANT) return;
        if (!window.confirm("Delete everything on this server and re-seed it? This cannot be undone without an export.")) return;
        button.disabled = true;
        backupFirst("rs-backup")
            .then(function () { return postJson(API + "/data/reset", { confirm: typed }); })
            .then(function (res) {
                toast("s", res.msg || "reset", 6000);
                byId("rs-confirm").value = "";
                renderOutcome(byId("rs-result"), res.msg, res.data && res.data.follow_up, true);
                return loadDataSummary();
            })
            .catch(function (err) {
                if (!err.reported) toast("f", err.message, 8000);
                syncResetButton();
            });
    });

    // --------------------------------------------------------- mcp endpoints

    /*
     * The MCP page (/{tenant}/admin/mcp). Names come from dynamic registration and provisioning,
     * so they reach the page through textContent only.
     */
    var MCP_LEVELS = { host: "Host", tenant: "Tenant", client: "Client" };
    var mcpEndpoints = [];

    function loadMcp() {
        return getJson(API + "/mcp/endpoints").then(function (res) {
            if (res.error) throw new Error(res.msg);
            mcpEndpoints = res.data.endpoints || [];

            var seen = {};
            fillSelect("mcp-tenant", mcpEndpoints.filter(function (e) {
                if (!e.tenant_id || seen[e.tenant_id]) return false;
                return (seen[e.tenant_id] = true);
            }).map(function (e) { return { value: e.tenant_id, label: e.tenant_id }; }), "", "All tenants");

            var off = Object.keys(MCP_LEVELS).filter(function (level) { return !res.data.levels[level]; });
            byId("mcp-off").textContent = off.length
                ? "Switched off on this server, so not listed: " +
                  off.map(function (level) { return "Mcp:" + MCP_LEVELS[level] + "Level"; }).join(", ") + "."
                : "";
            renderMcp();
        });
    }

    function renderMcp() {
        var body = byId("mcp-rows");
        if (!body) return;
        var words = byId("mcp-search").value.trim().toLowerCase().split(/\s+/).filter(Boolean);
        var tenant = byId("mcp-tenant").value;
        var level = byId("mcp-level").value;
        var shown = mcpEndpoints.filter(function (e) {
            if (tenant && e.tenant_id !== tenant) return false;
            if (level && e.level !== level) return false;
            var text = [e.name, e.tenant_id, e.client_id, e.url].join(" ").toLowerCase();
            return words.every(function (w) { return text.indexOf(w) > -1; });
        });

        byId("mcp-count").textContent = shown.length === mcpEndpoints.length
            ? mcpEndpoints.length + (mcpEndpoints.length === 1 ? " endpoint" : " endpoints")
            : shown.length + " of " + mcpEndpoints.length + " endpoints";

        body.textContent = "";
        shown.forEach(function (e) { body.appendChild(mcpRow(e)); });
        if (!shown.length) {
            var cell = node("td");
            cell.colSpan = 4;
            cell.appendChild(node("p", "ark-empty", mcpEndpoints.length ? "No endpoint matches." : "No MCP endpoints."));
            body.appendChild(node("tr")).appendChild(cell);
        }
    }

    function mcpRow(e) {
        var row = node("tr");
        row.appendChild(node("td")).appendChild(
            node("span", "ark-badge " + (e.level === "host" ? "ark-badge-agent" : "ark-badge-off"), MCP_LEVELS[e.level]));

        var name = row.appendChild(node("td"));
        name.appendChild(node("div", null, e.name + " "));
        if (e.client_id || e.tenant_id) name.appendChild(node("div", "ark-note", e.client_id || e.tenant_id));
        if (!e.is_active) name.firstChild.appendChild(node("span", "ark-badge ark-badge-warn", "inactive"));

        var address = row.appendChild(node("td")).appendChild(node("div", "ark-mcp-address"));
        var code = address.appendChild(node("code", null, e.url));
        var copy = address.appendChild(node("button", "ark-btn-ghost ark-btn-sm", "Copy"));
        copy.type = "button";
        copy.setAttribute("aria-label", "Copy the address of " + e.name);
        copy.addEventListener("click", function () { copyFrom(code, "address"); });

        var links = row.appendChild(node("td")).appendChild(node("div", "ark-mcp-links"));
        [["Server card", e.server_card], ["Configuration", e.config], ["Metadata", e.resource_metadata]].forEach(function (d) {
            var a = links.appendChild(node("a", null, d[0] + " \u2197"));
            a.href = d[1];
            a.target = "_blank";
            a.rel = "noopener";
            a.setAttribute("aria-label", d[0] + " of " + e.name + ", opens in a new tab");
        });
        return row;
    }

    on("mcp-search", "input", renderMcp);
    on("mcp-tenant", "change", renderMcp);
    on("mcp-level", "change", renderMcp);

    // ----------------------------------------------------------- audit trail

    /*
     * The Audit trail page (/{tenant}/admin/audit), over /api/oauth/v1/watch/settings. Addresses,
     * names and who saved what come from configuration and from other operators, so they reach the
     * page through textContent only. No response carries a key, only a hint such as arkw_sk_…9f2c.
     */
    var auditData = null;
    // The Ark.WayMaker's field names, which the server's refusals use, to this page's inputs.
    var AUDIT_FIELDS = {
        watch_endpoint: "au-endpoint", watch_api_key: "au-key",
        watch_application: "au-application", watch_environment: "au-environment"
    };
    var AUDIT_HEALTH = {
        waiting: "Holding events: the audit server is not answering. They are sent, in order, when it is back.",
        losing: "Losing events: some were refused or dropped. The counters below say which."
    };

    /** The settings in effect: the console's when it saved some, else configuration's, else null. */
    function auditInEffect(d) {
        if (d.source === "console" && d.console) return d.console.settings;
        if (d.source === "configuration") return d.configuration;
        return null;
    }

    function kvRow(list, term, value, asCode) {
        list.appendChild(node("dt", null, term));
        var dd = list.appendChild(node("dd"));
        if (value === null || value === undefined || value === "") dd.appendChild(node("span", "ark-hint", "—"));
        else if (asCode) dd.appendChild(node("code", null, String(value)));
        else dd.textContent = String(value);
        return dd;
    }

    function auditWhen(iso) {
        var date = new Date(iso);
        return isNaN(date.getTime()) ? String(iso || "") : date.toLocaleString();
    }

    function auditHost(url) {
        try { return new URL(url).host; } catch (e) { return url || ""; }
    }

    function loadAudit(fillForm) {
        return getJson(API + "/watch/settings").then(function (res) {
            if (res.error) throw new Error(res.msg);
            auditData = res.data;
            renderAudit();
            if (fillForm) fillAuditForm();
        });
    }

    function renderAudit() {
        var d = auditData;
        var s = d.status || {};
        var effect = auditInEffect(d);

        var head = byId("au-headline");
        head.textContent = "";
        var health = s.enabled ? (s.health || "ok") : "off";
        var state = head.appendChild(node("span", "ark-audit-state"));
        state.dataset.health = health;
        state.appendChild(node("span", "ark-audit-dot")).setAttribute("aria-hidden", "true");
        if (s.enabled) {
            var line = state.appendChild(node("span"));
            line.appendChild(node("strong", null, health === "ok" ? "Sending" : health === "waiting" ? "Holding events" : "Losing events"));
            line.appendChild(document.createTextNode(" to "));
            line.appendChild(node("code", null, auditHost(s.endpoint)));
            line.appendChild(document.createTextNode(" as "));
            line.appendChild(node("code", null, s.application || ""));
            line.appendChild(document.createTextNode(" (" + (s.environment || "") + ")."));
            if (health !== "ok") head.appendChild(node("span", "ark-audit-why", AUDIT_HEALTH[health] || ""));
        } else {
            var off = state.appendChild(node("span"));
            off.appendChild(node("strong", null, "Not sending"));
            off.appendChild(document.createTextNode(s.reason ? ": " + s.reason + "." : "."));
        }

        var list = byId("au-effective");
        list.textContent = "";
        list.appendChild(node("dt", null, "Settings from"));
        var from = list.appendChild(node("dd"));
        if (d.source === "console" && d.console) {
            from.appendChild(node("span", "ark-badge ark-badge-agent", "console"));
            from.appendChild(document.createTextNode(" saved " + auditWhen(d.console.updated_at) +
                (d.console.updated_by ? " by " + d.console.updated_by : "")));
        } else if (d.source === "configuration") {
            from.appendChild(node("span", "ark-badge ark-badge-off", "configuration"));
            from.appendChild(document.createTextNode(" ark_oauth_server:Watch"));
        } else {
            from.appendChild(node("span", "ark-badge ark-badge-off", "nothing"));
            from.appendChild(document.createTextNode(" no destination is set anywhere"));
        }
        if (effect) {
            kvRow(list, "Address", effect.endpoint, true);
            kvRow(list, "Application", effect.application || d.defaults.application, true);
            kvRow(list, "Environment", effect.environment || d.defaults.environment);
            kvRow(list, "API key", effect.key, true);
            kvRow(list, "Protocol trace", effect.include_protocol_trace ? "included" : "left out (who-did-what only)");
        }
        if (s.enabled) kvRow(list, "Spool", s.spool
            ? "on disk on this instance: events wait there while the audit server is away"
            : "none: events are held in memory only while the audit server is away");

        var counters = byId("au-counters");
        counters.textContent = "";
        counters.hidden = !s.enabled;
        if (s.enabled) {
            [["logged", s.logged], ["sent", s.sent], ["held on disk", s.spooled], ["replayed", s.replayed],
             ["refused", s.rejected], ["dropped", s.dropped], ["send failures", s.send_failures]].forEach(function (c) {
                var chip = counters.appendChild(node("span", "ark-audit-counter"));
                if ((c[0] === "refused" || c[0] === "dropped") && c[1] > 0) chip.dataset.bad = "true";
                chip.appendChild(node("strong", null, String(c[1] || 0)));
                chip.appendChild(document.createTextNode(" " + c[0]));
            });
        }
        byId("au-instance").textContent = "Figures and state are this instance's (" + d.instance +
            "): each instance sends its own events. The counters start again when the destination changes.";
        byId("au-window").textContent = String(d.refresh_seconds);

        // Configuration, and whether it is the one in effect.
        var allowed = d.allow_console_changes;
        byId("au-precedence").textContent = !allowed
            ? "Configuration is in effect, and the console cannot change it."
            : d.source === "console"
            ? "Not in effect: the destination saved in this console replaces it, on every instance, until you remove that."
            : d.source === "configuration"
            ? "In effect. A destination saved in this console would replace it, on every instance, until removed again."
            : "Configuration names no destination. Save one above, or set ark_oauth_server:Watch.";
        var config = byId("au-config");
        config.textContent = "";
        if (d.configuration) {
            var c = d.configuration;
            kvRow(config, "Sending", c.enabled ? "on" : "off (Enabled is false)");
            kvRow(config, "Address", c.endpoint, true);
            kvRow(config, "Application", c.application || d.defaults.application + " (default)", true);
            kvRow(config, "Environment", c.environment || d.defaults.environment + " (default)");
            kvRow(config, "API key", c.key || "not set", true);
            kvRow(config, "Protocol trace", c.include_protocol_trace ? "included" : "left out");
        } else {
            kvRow(config, "Address", null);
        }
        kvRow(config, "Spool folder", (d.configuration && d.configuration.spool_directory) ||
            "default: watch-spool/{machine} in the data directory");
        byId("au-revert-row").hidden = !(allowed && d.source === "console");

        byId("au-locked").hidden = allowed;
        byId("au-fieldset").disabled = !allowed;
    }

    function fillAuditForm() {
        var d = auditData;
        var effect = auditInEffect(d) || {};
        byId("au-enabled").checked = d.source !== "none" && !!effect.enabled;
        byId("au-endpoint").value = effect.endpoint || "";
        byId("au-key").value = "";
        byId("au-application").value = effect.application || "";
        byId("au-application").placeholder = d.defaults.application;
        byId("au-environment").value = effect.environment || "";
        byId("au-environment").placeholder = d.defaults.environment;
        byId("au-trace").checked = effect.include_protocol_trace !== false;

        var note = byId("au-key-note");
        note.textContent = "";
        if (effect.key) {
            note.appendChild(document.createTextNode("Leave blank to keep the key in use ("));
            note.appendChild(node("code", null, effect.key));
            note.appendChild(document.createTextNode("). An address on another server needs the key entered again."));
        } else {
            note.appendChild(document.createTextNode("A "));
            note.appendChild(node("strong", null, "secret"));
            note.appendChild(document.createTextNode(" key of the node (Admin → Applications there)."));
        }
        syncAuditForm();
        auditResult(null);
    }

    function syncAuditForm() {
        var enabled = byId("au-enabled").checked;
        byId("au-fields").hidden = !enabled;
        byId("au-test").hidden = !enabled;
        byId("au-save").textContent = enabled ? "Save" : "Save: turn the audit trail off";
        byId("au-http").hidden = !enabled || !/^http:\/\//i.test(byId("au-endpoint").value.trim());
        byId("au-save-anyway").hidden = true;
    }

    function auditPayload(skipTest) {
        return {
            enabled: byId("au-enabled").checked,
            endpoint: byId("au-endpoint").value.trim(),
            api_key: byId("au-key").value.trim(),
            application: byId("au-application").value.trim(),
            environment: byId("au-environment").value.trim(),
            include_protocol_trace: byId("au-trace").checked,
            skip_test: !!skipTest
        };
    }

    /** Shows a result under the form; null clears it. */
    function auditResult(ok, message) {
        var box = byId("au-result");
        box.hidden = ok === null;
        box.textContent = message || "";
        box.dataset.ok = ok ? "true" : "false";
    }

    function auditRefused(err) {
        var p = err.payload || {};
        auditResult(false, err.message);
        var input = p.field && byId(AUDIT_FIELDS[p.field]);
        if (input) input.focus();
        return p;
    }

    function auditBusy(busy) {
        ["au-test", "au-save", "au-save-anyway", "au-revert"].forEach(function (id) {
            var b = byId(id);
            if (b) b.disabled = busy;
        });
    }

    function saveAudit(skipTest) {
        var body = auditPayload(skipTest);
        var wasOn = auditData && auditData.status && auditData.status.enabled;
        if (!body.enabled && wasOn &&
            !window.confirm("Turn the audit trail off on every instance? The last event the audit server receives says who turned it off.")) return;
        auditBusy(true);
        auditResult(true, body.enabled && !skipTest ? "Testing, then saving…" : "Saving…");
        postJson(API + "/watch/settings", body).then(function (res) {
            auditData = res.data;
            renderAudit();
            fillAuditForm();
            auditResult(true, res.msg);
            toast("s", body.enabled ? "audit trail saved" : "audit trail turned off", 3000);
        }).catch(function (err) {
            var p = auditRefused(err);
            byId("au-save-anyway").hidden = !(p.data && p.data.can_skip);
        }).then(function () { auditBusy(false); });
    }

    on("au-enabled", "change", syncAuditForm);
    on("au-endpoint", "input", syncAuditForm);
    on("au-key-show", "click", function () {
        var input = byId("au-key");
        var show = input.type === "password";
        input.type = show ? "text" : "password";
        this.textContent = show ? "Hide" : "Show";
        this.setAttribute("aria-pressed", show ? "true" : "false");
    });
    on("au-test", "click", function () {
        auditBusy(true);
        auditResult(true, "Testing…");
        postJson(API + "/watch/test", auditPayload(false)).then(function (res) {
            auditResult(!!(res.data && res.data.ok), res.msg);
        }).catch(auditRefused).then(function () { auditBusy(false); });
    });
    on("au-form", "submit", function (e) {
        e.preventDefault();
        saveAudit(false);
    });
    on("au-save-anyway", "click", function () { saveAudit(true); });
    on("au-revert", "click", function () {
        if (!window.confirm("Remove the destination saved in the console? Every instance goes back to what configuration says.")) return;
        auditBusy(true);
        postJson(API + "/watch/settings/remove", {}).then(function (res) {
            auditData = res.data;
            renderAudit();
            fillAuditForm();
            auditResult(true, res.msg);
            toast("s", "configuration applies again", 3000);
        }).catch(auditRefused).then(function () { auditBusy(false); });
    });
    on("au-refresh", "click", function () {
        loadAudit(false).catch(function (err) { toast("f", err.message, 6000); });
    });

    // ----------------------------------------------------------------- start

    // Each page loads what it draws. The provisioning page needs the three lists its selects and
    // activation rows are built from, and none of the catalogue the console's editors use.
    bindUserPasswordDialog();

    var boot = PAGE === "provisioning"
        ? loadTenants().then(loadClients).then(loadUsers).then(renderCurl)
        : PAGE === "data"
        ? loadDataSummary()
        : PAGE === "mcp"
        ? loadMcp()
        : PAGE === "audit"
        ? loadAudit(true)
        : Promise.all([loadTenants(), loadScopes(), loadClaims()])
            .then(loadClients)
            .then(loadUsers)
            .then(loadMapping);

    boot.catch(function (err) {
        toast("f", "could not load the console: " + err.message, 8000);
    });
})();
