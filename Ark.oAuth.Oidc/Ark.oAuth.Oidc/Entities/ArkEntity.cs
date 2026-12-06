using Microsoft.EntityFrameworkCore.Metadata.Internal;
using System.ComponentModel.DataAnnotations.Schema;
using System.ComponentModel.DataAnnotations;
using Microsoft.EntityFrameworkCore;

namespace Ark.oAuth
{
    [Microsoft.AspNetCore.Mvc.ModelBinding.Validation.ValidateNever]
    public class ArkTenant
    {
        [Key]
        public string tenant_id { get; set; }
        public string name { get; set; }
        public string display { get; set; }
        public string rsa_public { get; set; }
        public string rsa_private { get; set; }
        public string issuer { get; set; }
        public string audience { get; set; }
        public int expire_mins { get; set; } = 480; // durations
        public string at { get; set; }
    }
    [Microsoft.AspNetCore.Mvc.ModelBinding.Validation.ValidateNever]
    public class ArkTenantConfig
    {
        [Key]
        public string tenant_id { get; set; }
        /// <summary>
        /// Never serialised. Loading the tenant for anything else in the same request (a bearer
        /// token is validated against it) fills this in behind the caller's back, and with it the
        /// tenant's private signing key: the client and mapping lists used to carry it out.
        /// </summary>
        [System.Text.Json.Serialization.JsonIgnore]
        [ForeignKey(nameof(tenant_id))]
        public ArkTenant tenant { get; set; }
        public string host_company_name { get; set; }
        public string client_logo { get; set; }
        public string host_logo { get; set; }
        public string activation_link { get; set; }
        public string privacy_policy_url { get; set; }
        public string host_website_url { get; set; }
        public string client_website_url { get; set; }
        public string terms_url { get; set; }
        public string at { get; set; }
    }
    [Index(nameof(tenant_id), nameof(client_id), IsUnique = true)]
    [Microsoft.AspNetCore.Mvc.ModelBinding.Validation.ValidateNever]
    public class ArkClient
    {
        [Key]
        [DatabaseGenerated(DatabaseGeneratedOption.Identity)]
        public string id { get; set; }
        public string tenant_id { get; set; }
        public string client_id { get; set; }
        public string? client_logo { get; set; }
        public string name { get; set; }
        public string display { get; set; }
        public string domain { get; set; }
        public string redirect_url { get; set; }
        public string logout_url { get; set; }
        public string? redirect_relative { get; set; }
        /// <summary>
        /// Never serialised. Loading the tenant for anything else in the same request (a bearer
        /// token is validated against it) fills this in behind the caller's back, and with it the
        /// tenant's private signing key: the client and mapping lists used to carry it out.
        /// </summary>
        [System.Text.Json.Serialization.JsonIgnore]
        [ForeignKey(nameof(tenant_id))]
        public ArkTenant tenant { get; set; }
        public int expire_mins { get; set; } = 480; // durations
        public string at { get; set; }

        // ---------------------------------------------------------------------
        // Standard OAuth 2.1 / OIDC client registration metadata (RFC 7591 names).
        // The legacy single-valued redirect_url / logout_url above are retained so the
        // v1 compatibility endpoints keep working; the plural forms win when populated.
        // ---------------------------------------------------------------------

        /// <summary>RFC 7591 client_name. Falls back to <see cref="display"/> / <see cref="name"/> when unset.</summary>
        public string? client_name { get; set; }
        /// <summary>
        /// PBKDF2 hash of the client secret. Null for public clients.
        ///
        /// Never serialised, in either direction: the management API used to return it to the
        /// console's browser in every client listing, and accept a replacement from any posted
        /// row. <see cref="has_client_secret"/> is what the console reads instead, and the stored
        /// value survives a save that does not carry it (see <c>DataAccess.UpsertClient</c>).
        /// </summary>
        [System.Text.Json.Serialization.JsonIgnore]
        public string? client_secret_hash { get; set; }
        /// <summary>Whether a secret is set — the one fact about it the console needs.</summary>
        [NotMapped]
        public bool has_client_secret => !string.IsNullOrEmpty(client_secret_hash);
        public DateTime? client_secret_expires_at { get; set; }
        /// <summary>client_secret_basic | client_secret_post | private_key_jwt | none</summary>
        public string token_endpoint_auth_method { get; set; } = "client_secret_basic";
        /// <summary>web | native | spa | service</summary>
        public string application_type { get; set; } = "web";
        public string? client_uri { get; set; }
        public string? policy_uri { get; set; }
        public string? tos_uri { get; set; }
        /// <summary>Client's own JWKS endpoint, used to verify private_key_jwt assertions.</summary>
        public string? jwks_uri { get; set; }

        public string? redirect_uris_ { get; set; }
        [NotMapped]
        public List<string> redirect_uris
        {
            get => JsonList.Read(redirect_uris_);
            set => redirect_uris_ = JsonList.Write(value);
        }
        public string? post_logout_redirect_uris_ { get; set; }
        [NotMapped]
        public List<string> post_logout_redirect_uris
        {
            get => JsonList.Read(post_logout_redirect_uris_);
            set => post_logout_redirect_uris_ = JsonList.Write(value);
        }
        public string? grant_types_ { get; set; }
        [NotMapped]
        public List<string> grant_types
        {
            get => JsonList.Read(grant_types_);
            set => grant_types_ = JsonList.Write(value);
        }
        public string? response_types_ { get; set; }
        [NotMapped]
        public List<string> response_types
        {
            get => JsonList.Read(response_types_);
            set => response_types_ = JsonList.Write(value);
        }
        public string? scopes_ { get; set; }
        [NotMapped]
        public List<string> scopes
        {
            get => JsonList.Read(scopes_);
            set => scopes_ = JsonList.Write(value);
        }
        public string? contacts_ { get; set; }
        [NotMapped]
        public List<string> contacts
        {
            get => JsonList.Read(contacts_);
            set => contacts_ = JsonList.Write(value);
        }

        public bool require_pkce { get; set; } = true;
        public bool require_par { get; set; }
        public bool require_consent { get; set; }
        public bool refresh_token_rotation { get; set; } = true;
        public bool is_active { get; set; } = true;

        public int access_token_lifetime_seconds { get; set; } = 3600;
        public int id_token_lifetime_seconds { get; set; } = 3600;
        public int refresh_token_lifetime_seconds { get; set; } = 1209600; // 14 days
        public int authorization_code_lifetime_seconds { get; set; } = 60;

        /// <summary>Hash of the registration access token issued by dynamic client registration (RFC 7591).</summary>
        [System.Text.Json.Serialization.JsonIgnore]
        public string? registration_access_token_hash { get; set; }

        /// <summary>
        /// Where to POST a logout token when a session this client took part in ends
        /// (OIDC Back-Channel Logout 1.0 §2.2). Empty means the client is not notified — its own
        /// application cookie then outlives the IdP session, which is the whole problem
        /// back-channel logout exists to solve.
        /// </summary>
        public string? backchannel_logout_uri { get; set; }

        /// <summary>
        /// Whether the logout token has to carry a <c>sid</c>. On by default, matching how this
        /// server signs users in: every browser session has a session id and puts it in the
        /// id_token, so a client can end exactly the session that was named rather than every
        /// session it holds for that subject.
        /// </summary>
        public bool backchannel_logout_session_required { get; set; } = true;

        /// <summary>
        /// Agent-to-agent (A2A): the clients allowed to obtain a token addressed to this one, as a
        /// JSON list of <see cref="ArkAgentCaller"/>. Empty, which is what every client starts
        /// with, means nobody may: a token whose audience is this client is issued only to a
        /// caller named here. See A2A.md.
        /// </summary>
        public string? a2a_callers_ { get; set; }
        [NotMapped]
        public List<ArkAgentCaller> a2a_callers
        {
            get => ArkAgentCaller.Read(a2a_callers_);
            set => a2a_callers_ = ArkAgentCaller.Write(value);
        }

        /// <summary>
        /// Marks this client as an agent: software that calls other clients, or is called by
        /// them, rather than an application people sign in to. The console shows it as a badge
        /// and the audit trail names it as one.
        ///
        /// A label, not a permission. It grants nothing and refuses nothing: who may call an
        /// agent is decided by <see cref="a2a_callers"/> alone, so an unmarked client that is
        /// listed as a caller still gets its token, and a marked one that nobody lists gets none.
        /// Null on a save means "not carried", and the stored value stays.
        /// </summary>
        public bool? is_agent { get; set; }

        /// <summary>
        /// How the answer to a sign-in reaches this client's redirect URI: <c>form_post</c>,
        /// <c>query</c> or <c>fragment</c>. Empty, which is what every client starts with, leaves
        /// it to the application: the mode its request names, and <c>query</c> when it names none.
        ///
        /// Set, it is the mode of a request that names none, and a request that names another one
        /// is refused (<c>invalid_request</c>) rather than answered in a mode the operator ruled
        /// out. The usual reason to set it is a firewall in front of the application that refuses
        /// the callback URL because it carries <c>iss=https://…</c> (RFC 9207): with
        /// <c>form_post</c> the same answer arrives in a POST body, and no application has to be
        /// redeployed for it. <c>iss</c> is never left out. See <see cref="ArkResponseModes"/>.
        ///
        /// Null on a save means "not carried", and the stored value stays; an empty string clears it.
        /// </summary>
        public string? response_mode { get; set; }

        /// <summary>True when this client has somewhere to receive a logout token.</summary>
        [NotMapped]
        public bool SupportsBackChannelLogout => !string.IsNullOrWhiteSpace(backchannel_logout_uri);

        // --- effective views: fall back to the legacy single-valued columns ---

        [NotMapped]
        public List<string> EffectiveRedirectUris =>
            redirect_uris.Count > 0
                ? redirect_uris
                : (string.IsNullOrWhiteSpace(redirect_url) ? new List<string>() : new List<string> { redirect_url });

        [NotMapped]
        public List<string> EffectivePostLogoutRedirectUris =>
            post_logout_redirect_uris.Count > 0
                ? post_logout_redirect_uris
                : (string.IsNullOrWhiteSpace(logout_url) ? new List<string>() : new List<string> { logout_url });

        [NotMapped]
        public List<string> EffectiveGrantTypes =>
            grant_types.Count > 0
                ? grant_types
                : new List<string> { "authorization_code", "refresh_token" };

        [NotMapped]
        public List<string> EffectiveResponseTypes =>
            response_types.Count > 0 ? response_types : new List<string> { "code" };

        [NotMapped]
        public List<string> EffectiveScopes =>
            scopes.Count > 0
                ? scopes
                : new List<string> { "openid", "profile", "email", "offline_access" };

        /// <summary>
        /// A client with no secret is public and must therefore use PKCE — except a
        /// private_key_jwt client, which has no secret because its credential is a key pair.
        ///
        /// Counting that one as public let the token endpoint accept it with nothing but its
        /// client_id (the "no credentials" path admits public clients), so its codes and refresh
        /// tokens were redeemable without the private key it was registered to prove.
        /// </summary>
        [NotMapped]
        public bool IsPublicClient =>
            string.Equals(token_endpoint_auth_method, "none", StringComparison.OrdinalIgnoreCase) ||
            (string.IsNullOrEmpty(client_secret_hash)
             && !string.Equals(token_endpoint_auth_method, "private_key_jwt", StringComparison.OrdinalIgnoreCase));
    }
    /// <summary>
    /// One entry of <see cref="ArkClient.a2a_callers"/>: a client that may call the agent the list
    /// belongs to, what it holds there, and whether it may bring a user along.
    /// </summary>
    /// <summary>
    /// The response modes of the authorization endpoint (OAuth 2.0 Multiple Response Type Encoding
    /// Practices, OAuth 2.0 Form Post Response Mode) and what a client registration may say about them.
    /// </summary>
    public static class ArkResponseModes
    {
        public const string Query = "query";
        public const string Fragment = "fragment";
        public const string FormPost = "form_post";

        public static readonly string[] All = { Query, Fragment, FormPost };

        public static bool IsKnown(string? mode) => mode is Query or Fragment or FormPost;

        /// <summary>
        /// The mode a client is registered for, or null when its application decides. A value
        /// this server does not know (a row edited by hand, an import from a later version) reads
        /// as "the application decides": sign-ins must not stop over it.
        /// </summary>
        public static string? Registered(ArkClient? client)
        {
            var mode = (client?.response_mode ?? "").Trim().ToLowerInvariant();
            return IsKnown(mode) ? mode : null;
        }

        /// <summary>
        /// What a server-wide default may be: <c>form_post</c>, or null for the default of the code
        /// flow (empty, <c>query</c>, or anything this server does not offer as a default). Never
        /// <c>fragment</c>: only an application that runs in the browser can read one, and that is
        /// said on its own registration.
        /// </summary>
        public static string? ForServer(string? configured) =>
            string.Equals((configured ?? "").Trim(), FormPost, StringComparison.OrdinalIgnoreCase) ? FormPost : null;

        /// <summary>
        /// The server's default (<c>Oidc:DefaultResponseMode</c>) as it applies to one request, or
        /// null where it does not: the client is registered for a mode of its own, it is a public
        /// client (a browser-only or native application, which a form post does not reach), or the
        /// redirect URI is not http(s).
        /// </summary>
        public static string? ServerDefault(string? configured, ArkClient? client, string? redirectUri)
        {
            if (ForServer(configured) == null || client == null || Registered(client) != null || client.IsPublicClient) return null;
            return Uri.TryCreate(redirectUri, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https" ? FormPost : null;
        }

        /// <summary>
        /// What a save may carry: null (not carried), empty (the application decides) or one of the
        /// three modes. Returns the value to store, or throws naming the three.
        /// </summary>
        public static string? ForSave(string? value)
        {
            if (value == null) return null;
            var mode = value.Trim().ToLowerInvariant();
            if (mode.Length == 0) return "";
            if (!IsKnown(mode))
                throw new ApplicationException($"response_mode '{value}' is not one of form_post, query, fragment (or empty, to leave it to the application).");
            return mode;
        }
    }

    public class ArkAgentCaller
    {
        /// <summary>The calling agent's client_id, in the same tenant.</summary>
        public string client_id { get; set; } = "";
        /// <summary>
        /// The authorization claims the caller holds at this agent when it calls as itself; they
        /// ride in the token as <c>ark_claims</c>, exactly as a user's do.
        /// </summary>
        public List<string> claims { get; set; } = new();
        /// <summary>
        /// Whether the caller may exchange a user's token for one addressed to this agent
        /// (RFC 8693). The token then carries the user's own claims here, never the caller's.
        /// </summary>
        public bool delegate_users { get; set; }

        static readonly System.Text.Json.JsonSerializerOptions Json = new() { PropertyNameCaseInsensitive = true };

        internal static List<ArkAgentCaller> Read(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return new List<ArkAgentCaller>();
            try
            {
                return (System.Text.Json.JsonSerializer.Deserialize<List<ArkAgentCaller>>(raw, Json) ?? new())
                    .Where(c => c != null && !string.IsNullOrWhiteSpace(c.client_id)).ToList();
            }
            catch
            {
                // An unreadable list grants nothing.
                return new List<ArkAgentCaller>();
            }
        }

        internal static string Write(List<ArkAgentCaller>? values) =>
            System.Text.Json.JsonSerializer.Serialize(values ?? new List<ArkAgentCaller>());
    }
    [Microsoft.AspNetCore.Mvc.ModelBinding.Validation.ValidateNever]
    [Index(nameof(email), IsUnique = true)]
    public class ArkUser
    {
        [Key]
        [DatabaseGenerated(DatabaseGeneratedOption.Identity)]
        public string id { get; set; } 
        public string email { get; set; } // used for login
        /// <summary>
        /// The password hash — or, for a service account, its long-lived bearer token. Neither is
        /// serialised: the user listing used to send both to the console's browser.
        /// </summary>
        [System.Text.Json.Serialization.JsonIgnore]
        public string? hash_pw { get; set; }
        /// <summary>
        /// The activation / reset link's secret. Whoever holds it sets the password on the
        /// anonymous reset page, so it goes out by email only, never through the API.
        /// </summary>
        [System.Text.Json.Serialization.JsonIgnore]
        public string? ref_uid { get; set; } // referecee uid, used in url sent to email
        public bool? reset_mode { get; set; } = false; // password reset mode is in enabled sate, if false, all is well
        public bool? emailed { get; set; } = false; // set to true, once email is sent successful 
        public string name { get; set; } // full name
        public string type { get; set; } = "user"; // type of account - defaul: null, 'user', 'service'
        /// <summary>
        /// Whether the account may sign in at all, anywhere on the server.
        ///
        /// The client-level switch is <see cref="ArkClient.is_active"/>; this is the user-level
        /// one, and the two are reported separately at sign-in so the person in front of the
        /// screen is told which of the two is off rather than being handed a credentials error
        /// for something their password cannot fix.
        /// </summary>
        public bool is_active { get; set; } = true;
        /// <summary>
        /// The tenant that created the account and may manage it: set its password, switch it off,
        /// end its sessions. Null, which is every account made by the operator, belongs to the
        /// server and only the operator manages it.
        ///
        /// Accounts are shared by the whole server — a login id exists once, and a person may be
        /// given access in several tenants — so without an owner an administrator of one tenant
        /// could set the password of somebody who signs in at another. Other tenants may still
        /// grant the person access; they cannot change the account. Null on a save means "not
        /// carried", and the stored value stays.
        /// </summary>
        public string? home_tenant_id { get; set; }
        public string at { get; set; }
    }
    [Microsoft.AspNetCore.Mvc.ModelBinding.Validation.ValidateNever]
    [Index(nameof(email), nameof(tenant_id), nameof(client_id), IsUnique = true)]
    public class ArkUserClientClaim
    {
        [Key]
        [DatabaseGenerated(DatabaseGeneratedOption.Identity)]
        public string id { get; set; }
        public string email { get; set; } // used for login
        public string client_id { get; set; }
        /// <summary>Never serialised: see <see cref="tenant"/>.</summary>
        [System.Text.Json.Serialization.JsonIgnore]
        [ForeignKey(nameof(client_id))]
        public ArkClient client { get; set; }
        public string? tenant_id { get; set; }
        /// <summary>
        /// Never serialised. Loading the tenant for anything else in the same request (a bearer
        /// token is validated against it) fills this in behind the caller's back, and with it the
        /// tenant's private signing key: the client and mapping lists used to carry it out.
        /// </summary>
        [System.Text.Json.Serialization.JsonIgnore]
        [ForeignKey(nameof(tenant_id))]
        public ArkTenant tenant { get; set; }
        public string? claims_ { get; set; }
        [NotMapped]
        public List<string> claims
        {
            get => System.Text.Json.JsonSerializer.Deserialize<List<string>>(string.IsNullOrEmpty(claims_) ? "[]" : claims_);
            set => claims_ = System.Text.Json.JsonSerializer.Serialize(value ?? new List<string>());
        }
        public string at { get; set; }
    }
    [Microsoft.AspNetCore.Mvc.ModelBinding.Validation.ValidateNever]
    public class ArkClaim
    {
        [Key]
        public string key { get; set; }
        public string display { get; set; }
    }
    public class PkceCodeFlow
    {
        [Key]
        public string code { get; set; }
        string _client_id;
        public string client_id { get => (_client_id ?? "").ToLower(); set => _client_id = value; }
        public string? client_secret { get; set; }
        string _redirect_uri;
        public string redirect_uri { get => (_redirect_uri ?? "").ToLower(); set => _redirect_uri = value; }
        string _audience;
        public string audience { get => (_audience ?? "").ToLower(); set => _audience = value; }
        string _response_type;
        public string response_type { get => (_response_type ?? "").ToLower(); set => _response_type = value; }
        public string code_challenge { get; set; } //code_verifier
        string _code_challenge_method;
        public string code_challenge_method { get => (_code_challenge_method ?? "").ToLower(); set => _code_challenge_method = value; }
        public string? state { get; set; }
        public bool inactivate { get; set; }
        public string? access_token { get; set; }
        public string? scopes { get; set; }
        public string? claims { get; set; }
        public string? refresh_token { get; set; }
        public DateTime expires_at { get; set; }
        public DateTime created_at { get; set; } = DateTime.UtcNow;
    }
    public class ArkServiceAccount
    {
        [Key]
        public string account_id { get; set; }
        public string client_secret { get; set; }
        public int expiration_mins { get; set; } = 525600;
        public string access_token { get; set; }
        public string client_id { get; set; }
        public string claims_ { get; set; }
        [NotMapped]
        public List<ArkClaim> claims
        {
            get => System.Text.Json.JsonSerializer.Deserialize<List<ArkClaim>>(claims_ ?? "[]");
            set => claims_ = System.Text.Json.JsonSerializer.Serialize(value);
        }
        public bool is_active { get; set; } = true;
    }

    [Microsoft.AspNetCore.Mvc.ModelBinding.Validation.ValidateNever]
    // Read newest-first and purged oldest-first (Oidc:AuditRetentionDays); both walk this.
    [Index(nameof(at))]
    public class ArkAudit
    {
        [Key]
        [DatabaseGenerated(DatabaseGeneratedOption.Identity)]
        public string id { get; set; }
        public string ref_key { get; set; }
        public string ref_val { get; set; }
        public string log_type { get; set; }
        public string message { get; set; }
        public string details { get; set; }
        public string by { get; set; }
        public string ip { get; set; }
        public DateTime at { get; set; } = DateTime.UtcNow;

    }
    [Microsoft.AspNetCore.Mvc.ModelBinding.Validation.ValidateNever]
    [Index(nameof(email), IsUnique = true)]
    public class ArkAuthStatusTrace
    {
        [Key]
        [DatabaseGenerated(DatabaseGeneratedOption.Identity)]
        public int id { get; set; }
        public string email { get; set; }
        public int retry_count { get; set; }
        public bool complex_policy { get; set; } = false;
        public string ip { get; set; }
        public DateTime at { get; set; } = DateTime.UtcNow;

    }
}
