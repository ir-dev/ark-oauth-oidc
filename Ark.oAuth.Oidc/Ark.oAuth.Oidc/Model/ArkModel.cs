namespace Ark.oAuth.Oidc
{
    public class ArkJwt
    {
        string _email = null;
        public string email
        {
            get
            {
                if (string.IsNullOrEmpty(_email) && !string.IsNullOrEmpty(id_token))
                {
                    var handler = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler();
                    var decodedValue = handler.ReadJwtToken(id_token);
                    if (decodedValue != null) _email = decodedValue.Claims.First(tt => tt.Type == "email").Value;
                }
                return _email ?? "";
            }
            set
            {
                _email = value;
            }
        }
        public string code { get; set; }
        public string access_token { get; set; }
        public string expires_in { get; set; }
        public string refresh_token { get; set; }
        public string id_token { get; set; }
        public string project_id { get; set; }
        public ArkError error { get; set; }
    }
    public class ArkError
    {
        public string code { get; set; }
        public string message { get; set; }
        public List<ArkErr> errors { get; set; } = new List<ArkErr>();
    }
    public class ArkErr
    {
        public string message { get; set; }
        public string domain { get; set; }
        public string reason { get; set; }
    }
    public class ArkAuthServerConfig
    {
        public string TenantId { get; set; }
        public string BasePath { get; set; }
        public string UploadPath { get; set; }
        public string Provider { get; set; }
        public string DefaultPw { get; set; }

        /// <summary>
        /// <see cref="DefaultPw"/>, for an account about to be created on it — refused when it is
        /// empty or still a <c>&lt;&lt;placeholder&gt;&gt;</c>.
        ///
        /// The admin seed already refused those; account creation did not. The sample host ships
        /// <c>"DefaultPw": "&lt;&lt;change-me&gt;&gt;"</c> with admin_managed, so every account created
        /// in the console or through provisioning signed in with a password published in this
        /// repository, and an unset value threw from deep inside the hashing instead.
        /// </summary>
        public string RequireDefaultPw()
        {
            var value = (DefaultPw ?? "").Trim();
            if (value.Length == 0 || (value.StartsWith("<<") && value.EndsWith(">>")))
                throw new ApplicationException(
                    "ark_oauth_server:DefaultPw is not set (or is still a <<placeholder>>), so a new account " +
                    "has no password to start on. Set it to a strong value, or use UserPasswordMode=email_based.");
            return DefaultPw;
        }
        /// <summary>
        /// How newly created user passwords are onboarded.
        ///
        /// Supported values are:
        ///
        ///   * <c>admin_managed</c> — always create the account on <see cref="DefaultPw"/> and let
        ///     an operator set or communicate the password out of band;
        ///   * <c>email_based</c> — create email-address accounts in <c>reset_mode</c> and send an
        ///     activation link; plain usernames still fall back to <see cref="DefaultPw"/>;
        ///   * <c>auto</c> (or unset) — legacy behaviour: respect the caller's request, which is
        ///     what the existing console and provisioning API already do.
        /// </summary>
        public string UserPasswordMode { get; set; }
        /// <summary>
        /// Hours an activation or password-reset link stays usable after it is sent; 0 means it
        /// never expires. The link is a bearer credential for the account sitting in a mailbox,
        /// so an unread one should not keep working indefinitely. An expired link is re-sent
        /// from the console's reset action.
        /// </summary>
        public int PasswordLinkLifetimeHours { get; set; } = 72;
        public bool EnableLogTrace { get; set; }
        /// <summary>
        /// Where the ASP.NET Core data-protection key ring is kept: <c>auto</c> (default),
        /// <c>database</c> or <c>off</c>. In the database, every instance behind a load balancer
        /// shares one ring, which is what lets a sign-in form drawn by one instance be accepted by
        /// another; <c>auto</c> does that on every provider except SQLite. A host that configures
        /// its own key storage always wins. See <see cref="ArkKeyRingConfigurator"/>.
        /// </summary>
        public string DataProtectionKeys { get; set; }
        public string BaseUrl { get; set; }
        public string CcList { get; set; }
        public string BccList { get; set; }
        public ArkEmailConfig EmailConfig { get; set; }
        /// <summary>
        /// Whether the "Powered by Ark Identity Server" mark is drawn under the sign-in card and in
        /// the admin console's footer. On by default; the Ark.WayMaker asks. False leaves only the
        /// host's own brand on the pages users see — the console footer still names the package
        /// version, which is what an operator quotes when reporting a problem.
        /// </summary>
        public bool ShowPoweredBy { get; set; } = true;
        /// <summary>Standard OAuth 2.1 / OIDC behaviour. Optional — every value has a default.</summary>
        public Protocol.ArkOidcOptions Oidc { get; set; } = new Protocol.ArkOidcOptions();
        /// <summary>The first account seeded into a brand-new database. See <see cref="ArkAdminUserConfig"/>.</summary>
        public ArkAdminUserConfig AdminUser { get; set; } = new ArkAdminUserConfig();
        /// <summary>The bundled v2 admin console. Optional — every value has a working default.</summary>
        public ArkAdminConsoleConfig Admin { get; set; } = new ArkAdminConsoleConfig();
        /// <summary>Who may drive the management API, and how. See <see cref="ArkManagementConfig"/>.</summary>
        public ArkManagementConfig Management { get; set; } = new ArkManagementConfig();
        /// <summary>The first-run Ark.WayMaker. See <see cref="ArkSetupConfig"/>.</summary>
        public ArkSetupConfig Setup { get; set; } = new ArkSetupConfig();
        /// <summary>
        /// The audit trail sent to an ARK-RAPID Watch node. Optional: with no endpoint or no key
        /// nothing is sent and nothing is started. See <see cref="ArkWatchConfig"/>.
        /// </summary>
        public ArkWatchConfig Watch { get; set; } = new ArkWatchConfig();
        /// <summary>The MCP servers: setup, host, tenant and client level. See <see cref="ArkMcpConfig"/>.</summary>
        public ArkMcpConfig Mcp { get; set; } = new ArkMcpConfig();
        /// <summary>
        /// Switches that bring an older behaviour back while an application that depends on it is
        /// fixed. Every one is off by default. See <see cref="ArkCompatConfig"/>.
        /// </summary>
        public ArkCompatConfig Compat { get; set; } = new ArkCompatConfig();

        /// <summary>The parsed onboarding mode, defaulting to the legacy auto behaviour.</summary>
        public ArkUserPasswordMode EffectiveUserPasswordMode =>
            (UserPasswordMode ?? "").Trim().ToLowerInvariant() switch
            {
                "admin" or "admin_managed" or "admin-managed" or "default_password" or "default-password"
                    => ArkUserPasswordMode.AdminManaged,
                "email" or "email_based" or "email-based" or "activation_email" or "activation-email"
                    => ArkUserPasswordMode.EmailBased,
                _ => ArkUserPasswordMode.Auto
            };

        /// <summary>
        /// Whether a user with this login identifier should be sent through the email activation
        /// flow when the caller asked for it.
        /// </summary>
        public bool ShouldUseEmailPasswordFlow(string loginId, bool requestedByCaller = true)
        {
            if (!ark.net.util.EmailUtil.IsValidFormat(loginId)) return false;

            return EffectiveUserPasswordMode switch
            {
                ArkUserPasswordMode.AdminManaged => false,
                ArkUserPasswordMode.EmailBased => true,
                _ => requestedByCaller
            };
        }
    }

    public enum ArkUserPasswordMode
    {
        Auto,
        AdminManaged,
        EmailBased
    }

    /// <summary>
    /// The administrator account created when the database is first built, bound from
    /// <c>ark_oauth_server:AdminUser</c>.
    ///
    /// It used to be <c>admin</c> / <c>admin</c>, compiled in — the same credentials on every
    /// deployment of this server, for the one account that can administer every tenant on it.
    /// <see cref="Password"/> is therefore required: seeding stops with a message naming the
    /// setting rather than falling back to anything guessable.
    ///
    /// Only read while the database is being created. Changing it afterwards renames nothing and
    /// resets no password — use the console for that.
    /// </summary>
    public class ArkAdminUserConfig
    {
        /// <summary>Login identifier. Does not have to be an email address. Defaults to <c>admin</c>.</summary>
        public string Username { get; set; }
        /// <summary>
        /// Initial password. Required; falls back to <c>ark_oauth_server:DefaultPw</c> when unset, so a
        /// deployment that already configures one password does not have to configure two.
        /// </summary>
        public string Password { get; set; }
        /// <summary>Display name for the account. Defaults to <c>Admin User</c>.</summary>
        public string Name { get; set; }
    }

    /// <summary>
    /// Observability, bound from <c>ark_oauth_server:Watch</c>: where the identity provider sends
    /// its audit trail.
    ///
    /// The provider has always kept a trace in its own database (<c>EnableLogTrace</c>). This is
    /// the same trail, structured, sent to an ARK-RAPID Watch node — a separate, tamper-evident
    /// audit server — through the <c>Ark.Watch.Client</c> package: who signed in, which token went
    /// to whom, which agent called which on whose behalf, and who changed what in the console.
    ///
    /// It is off until both <see cref="Endpoint"/> and <see cref="ApiKey"/> are set. Without them
    /// no client is created, no thread is started and no file is written. Sending never blocks a
    /// request and never fails one: events go to an in-memory ring, a background worker ships
    /// them, and while the node is away they wait in <see cref="SpoolDirectory"/>.
    ///
    /// The Ark.WayMaker asks for these; a server configured any other way sets them like any
    /// other setting, with the key from the environment
    /// (<c>ark_oauth_server__Watch__ApiKey</c>) rather than a file.
    /// </summary>
    public class ArkWatchConfig
    {
        /// <summary>False stops sending without removing the settings. Default true.</summary>
        public bool Enabled { get; set; } = true;
        /// <summary>The node's address, e.g. <c>https://audit.example.com/</c>.</summary>
        public string Endpoint { get; set; }
        /// <summary>A secret API key of the node (<c>arkw_sk_…</c>). Never a public key.</summary>
        public string ApiKey { get; set; }
        /// <summary>The application the events are filed under. Defaults to <c>ark-idp</c>.</summary>
        public string Application { get; set; }
        /// <summary>The environment label on every event. Defaults to the host's environment name.</summary>
        public string Environment { get; set; }
        /// <summary>
        /// Where events wait while the node cannot be reached. Defaults to <c>watch-spool/{machine}</c>
        /// in the setup data directory, when that can be written; <c>none</c> keeps them in memory
        /// only. Each instance needs a folder of its own.
        /// </summary>
        public string SpoolDirectory { get; set; }
        /// <summary>
        /// Also send the high-volume protocol trace: every authorization request, pushed request,
        /// device code and ordinary token issued. Off, only the events that say who did what are
        /// sent — sign-ins, refusals, agent-to-agent tokens, revocations and every change made
        /// through the console or the management API. Default true.
        /// </summary>
        public bool IncludeProtocolTrace { get; set; } = true;
        /// <summary>
        /// Whether the operator may change the destination in the admin console (the <b>Audit
        /// trail</b> page). Settings saved there are kept in the database, reach every instance
        /// without a restart and take precedence over this section until they are removed. False
        /// pins the trail to configuration: the page only shows it, the API refuses changes, and a
        /// destination saved there earlier is ignored. Default true. Set it where the operator
        /// cannot, such as the environment, when the audit destination is a compliance control.
        /// </summary>
        public bool AllowConsoleChanges { get; set; } = true;

        /// <summary>The application name events are filed under when none is configured.</summary>
        public const string DefaultApplication = "ark-idp";

        /// <summary>Whether there is enough here to send anything.</summary>
        public bool IsConfigured =>
            Enabled && !string.IsNullOrWhiteSpace(ApiKey)
            && Uri.TryCreate((Endpoint ?? "").Trim(), UriKind.Absolute, out var uri)
            && uri.Scheme is "http" or "https";
    }

    /// <summary>
    /// <c>ark_oauth_server:Compat</c>: older behaviours that a standards fix replaced, each one
    /// brought back by its own switch while an application that relied on it is put right. Every
    /// switch is off by default, and each refusal or use is still recorded in the audit trail.
    /// </summary>
    public class ArkCompatConfig
    {
        /// <summary>
        /// Ignore a <c>request</c> parameter (a request object) on <c>/authorize</c> and run the
        /// request on its plain parameters, as earlier releases did. Off, such a request is
        /// refused with <c>request_not_supported</c> (OIDC Core §3.1.2.6), which is what discovery
        /// has always said (<c>request_parameter_supported: false</c>). Turn it on only for an
        /// application that sends a request object beside complete plain parameters, until it
        /// stops: the object's contents are never read either way.
        /// </summary>
        public bool IgnoreRequestObject { get; set; }
    }

    /// <summary>
    /// The server's own MCP (Model Context Protocol) endpoints, bound from
    /// <c>ark_oauth_server:Mcp</c>. See MCP.md.
    ///
    /// An agent drives this server through them, at the level its credential reaches:
    ///
    ///   * <c>/ark-idp/mcp</c> — setup, while the server is unconfigured (the setup code is the
    ///     bearer token); from then on the host level, for the operator;
    ///   * <c>/{tenant}/mcp</c> — administration of that tenant, for its machine client;
    ///   * <c>/{tenant}/mcp/{client_id}</c> — one application, for that application and its users.
    ///
    /// On by default and inert without a credential: none of these answers a tool call to a caller
    /// who could not already do the same thing elsewhere, or whom an operator has not deliberately
    /// admitted. Every level takes only a token addressed to it.
    /// </summary>
    public class ArkMcpConfig
    {
        /// <summary>False removes every MCP endpoint, its metadata and the resource handling at the token endpoint.</summary>
        public bool Enabled { get; set; } = true;
        /// <summary><c>/ark-idp/mcp</c>, setup included.</summary>
        public bool HostLevel { get; set; } = true;
        /// <summary><c>/{tenant}/mcp</c>.</summary>
        public bool TenantLevel { get; set; } = true;
        /// <summary><c>/{tenant}/mcp/{client_id}</c>.</summary>
        public bool ClientLevel { get; set; } = true;
        /// <summary>
        /// Serve only the tools that look: every tool that changes something is refused, whatever
        /// the caller holds. Setup is not affected, since all it does is change something.
        /// </summary>
        public bool ReadOnly { get; set; }
        /// <summary>
        /// Accept a client_id and secret (<c>Authorization: Basic</c>) in place of an access token:
        /// the machine client at the host and tenant levels, the application itself at its own.
        /// It is the same secret the token endpoint of this server takes, sent to the same server;
        /// an agent that can be given only a fixed header needs it. False requires a token.
        /// </summary>
        public bool AllowClientSecret { get; set; } = true;
        /// <summary>Largest request body accepted, in kilobytes.</summary>
        public int MaxRequestKilobytes { get; set; } = 1536;
    }

    /// <summary>
    /// The first-run Ark.WayMaker, bound from <c>ark_oauth_server:Setup</c>.
    ///
    /// A server with no <c>TenantId</c> or no <c>ConnectionStrings:ArkAuthConnection</c> is not
    /// configured, and while it is not, every request goes to the Ark.WayMaker at <c>/ark-idp/setup</c>.
    /// The Ark.WayMaker writes what it collects to <c>settings.json</c> in <see cref="DataPath"/>, which
    /// is read as configuration from then on — above appsettings.json, below user secrets,
    /// environment variables and the command line — so any value it wrote can still be overridden
    /// the usual way. A server configured any other way never sees the Ark.WayMaker.
    /// </summary>
    public class ArkSetupConfig
    {
        /// <summary>
        /// False turns the Ark.WayMaker off: an unconfigured server then fails the way it always did,
        /// naming the missing setting. For deployments that are only ever configured by pipeline.
        /// </summary>
        public bool Enabled { get; set; } = true;

        /// <summary>
        /// Require the setup code even from this machine. By default a request from a loopback
        /// address with no forwarding headers needs none — that is the developer at
        /// <c>dotnet run</c> — and any other request needs the code printed in the server log.
        /// </summary>
        public bool RequireToken { get; set; }

        /// <summary>
        /// The directory the Ark.WayMaker writes to: <c>settings.json</c>, the uploaded logos and the
        /// setup code. Defaults to <c>ark-idp-data</c> under the content root. In a container,
        /// point it at a persistent volume — the settings are the server's configuration.
        /// </summary>
        public string? DataPath { get; set; }

        /// <summary>
        /// Opens the setup link, <c>{BaseUrl}/ark-idp/setup#key={AccessKey}</c>, for someone who cannot
        /// read the server's log: the Ark.WayMaker trades the key for the setup code and carries on. At least
        /// 16 characters, from the platform's settings or a secret store and never from a committed file.
        /// With a key, the setup code is derived from it, so it is the same on every instance and after
        /// every restart. Setup finished, the link answers 404 and the key can be removed.
        /// </summary>
        public string? AccessKey { get; set; }
    }

    /// <summary>Behaviour of the admin console shipped inside this package.</summary>
    public class ArkAdminConsoleConfig
    {
        /// <summary>
        /// Where the console's <b>Sign out</b> link goes.
        ///
        /// The console is a page in the host application, so its session is the host's
        /// authentication cookie — which only the host can drop. Point this at the host's own
        /// sign-out route (the sample host uses <c>/Home/SignOutAll</c>, which signs out of both the
        /// cookie and the OIDC scheme). Left empty, the link falls back to the tenant's
        /// <c>end_session_endpoint</c>, which ends the session at the IdP but leaves the host's
        /// cookie in place until it expires.
        /// </summary>
        public string SignOutUrl { get; set; }

        /// <summary>
        /// Where the built-in sign-in (<c>AddArkIdp</c>) lands once the tokens are validated, when
        /// it was started for no page in particular: at <c>/</c>, or at <c>/ark-idp/signin</c>
        /// without a <c>returnUrl</c>. A sign-in started on the way to a page goes back to that page
        /// instead. A path (<c>/dashboard</c>) is relative to this app; an absolute URL may be
        /// anywhere. Empty: the server's root, which is the console unless the host maps <c>/</c>
        /// itself. The Ark.WayMaker asks, defaulting to the public URL.
        /// </summary>
        public string LandingUrl { get; set; }

        /// <summary>The operator's data page at /{tenant}/admin/data — see <see cref="ArkDataToolsConfig"/>.</summary>
        public ArkDataToolsConfig DataTools { get; set; } = new ArkDataToolsConfig();
    }

    /// <summary>
    /// Export, import and factory reset (<c>ark_oauth_server:Admin:DataTools</c>).
    ///
    /// All of it is restricted to the operator account whatever these say. They exist for the
    /// deployment that wants the destructive half switched off outright — a production server
    /// that is only ever restored by its own pipeline, say — without losing the export.
    /// Every value defaults to on, so a configuration written before this section existed gets
    /// the page as documented.
    /// </summary>
    public class ArkDataToolsConfig
    {
        /// <summary>The whole page and its API. Off hides the nav link and answers 404.</summary>
        public bool Enabled { get; set; } = true;
        /// <summary>Wipe every table and re-seed. Off refuses with 403 before anything is read.</summary>
        public bool AllowReset { get; set; } = true;
        /// <summary>Import in any mode. Off leaves export only.</summary>
        public bool AllowImport { get; set; } = true;
        /// <summary>
        /// The <c>replace</c> import mode, which empties the database before loading the file.
        /// Separate from <see cref="AllowImport"/> because the two merge modes never delete a row.
        /// </summary>
        public bool AllowReplace { get; set; } = true;
        /// <summary>Largest import body accepted, in megabytes.</summary>
        public int MaxImportMegabytes { get; set; } = 100;
    }

    /// <summary>
    /// The management API (<c>ark_oauth_server:Management</c>): who may call it besides the
    /// operator's console session, and the switches around it.
    ///
    /// The API itself answers only to the operator — see <see cref="ArkManagementAuth"/>. Nothing
    /// here widens that; these settings decide how a pipeline proves it is acting for the
    /// operator, and nothing in this section is needed by a deployment administered from the
    /// console alone.
    /// </summary>
    public class ArkManagementConfig
    {
        /// <summary>The shortest <see cref="MachineClientSecret"/> accepted.</summary>
        public const int MinMachineClientSecretLength = 16;

        /// <summary>
        /// The secret of the machine client (<c>{TenantId}_machine</c>), applied on start-up.
        ///
        /// The machine client is seeded without a secret, so on a new deployment nothing can
        /// obtain a management token until somebody presses <b>Regenerate secret</b> in the
        /// console — which a deployment provisioned from a pipeline cannot do. Set this and the
        /// client gets it on first boot; change it and the next start rotates it. While it is
        /// set, the console refuses to regenerate this client's secret, because the next restart
        /// would silently put this one back.
        ///
        /// Whoever can read this value is the operator. Keep it in a key vault reference or an
        /// environment variable, never in a settings file under source control. A
        /// <c>&lt;&lt;placeholder&gt;&gt;</c> counts as unset.
        /// </summary>
        public string? MachineClientSecret { get; set; }

        /// <summary>
        /// Clients whose device-code tokens (RFC 8628) may drive the management API, for a person
        /// at a terminal rather than a pipeline. Empty by default.
        ///
        /// A token from one of these is admitted only when it carries <c>client.register</c>, the
        /// person who approved the code is the operator, and the client is registered as public,
        /// for the device-code grant and no redirect URIs — so its tokens can come from nowhere
        /// but a code approved on this server. Device-code phishing (someone starts a flow and
        /// sends the operator the user code) is the risk this accepts; leave it empty unless a
        /// CLI needs it.
        /// </summary>
        public List<string> OperatorDeviceClients { get; set; } = new List<string>();

        /// <summary>
        /// Whether <c>/api/migration</c> answers at all. Off by default: the schema updates itself
        /// on start-up, and running or rolling back a script by hand is a repair, not routine.
        /// When off the path answers 404, so a probe cannot confirm it exists; when on it is
        /// still operator-only.
        /// </summary>
        public bool AllowMigrationEndpoint { get; set; }

        /// <summary><see cref="MachineClientSecret"/>, or null when it is empty or a placeholder.</summary>
        public string? ConfiguredMachineClientSecret
        {
            get
            {
                var trimmed = (MachineClientSecret ?? "").Trim();
                if (trimmed.Length == 0 || (trimmed.StartsWith("<<") && trimmed.EndsWith(">>"))) return null;
                return trimmed;
            }
        }
    }
    public class ArkEmailConfig
    {
        public string email { get; set; }
        public string pw { get; set; }
        public string from { get; set; }
        public string display { get; set; }
        public string subject { get; set; }
        public string smtp { get; set; }
        public int port { get; set; }
        public string host_logo { get; set; }
        public string client_logo { get; set; }
        public string client_website_url { set; get; }
        public string host_website_url { set; get; }
        public string activation_link { set; get; }
        public string privacy_policy_url { set; get; }
        public string terms_url { set; get; }
        public string host_company_name { set; get; }
        public string host_company_display { set; get; }
    }
}
