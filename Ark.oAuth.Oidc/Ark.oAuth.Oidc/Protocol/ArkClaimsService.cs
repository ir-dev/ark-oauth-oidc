using Microsoft.EntityFrameworkCore;

namespace Ark.oAuth.Oidc.Protocol
{
    /// <summary>
    /// Resolves scopes to claims.
    ///
    /// Two different notions of "claim" meet here and are kept apart on purpose:
    ///  * <b>identity claims</b> — OIDC standard claims (name, email, ...) unlocked by scopes
    ///    such as `profile` and `email`. These go in the ID token and /userinfo.
    ///  * <b>authorization claims</b> — the tenant's own per-user-per-client permission strings
    ///    held in <see cref="ArkUserClientClaim"/>. These ride in the access token under
    ///    `ark_claims` and are what an application actually authorizes against.
    /// </summary>
    public class ArkClaimsService
    {
        private readonly ArkDataContext _ctx;

        public ArkClaimsService(ArkDataContext ctx)
        {
            _ctx = ctx;
        }

        // One request asks about the same account and the same access mapping several times over —
        // a refresh checks the account is active, checks it still has access, reads its claims
        // for the access token and its profile for the ID token. This service lives for one
        // request, so what it has already read it does not read again. Only rows that were found
        // are remembered, and nothing outlives the request: the next one reads the database.
        private readonly Dictionary<string, ArkUser> _users = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, ArkUserClientClaim> _mappings = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>The account behind a login id or token subject, or null. Read once per request.</summary>
        public async Task<ArkUser?> FindUserAsync(string? subject)
        {
            var key = (subject ?? "").Trim();
            if (key.Length == 0) return null;
            if (_users.TryGetValue(key, out var held)) return held;
            var user = await ArkLookup.UserAsync(_ctx, key);
            if (user != null) _users[key] = user;
            return user;
        }

        private async Task<ArkUserClientClaim?> FindMappingAsync(string? subject, string? tenantId, ArkClient client)
        {
            var key = $"{(subject ?? "").Trim()}\n{tenantId}\n{client.id}";
            if (_mappings.TryGetValue(key, out var held)) return held;
            var mapping = await ArkLookup.MappingAsync(_ctx, subject, tenantId, client.id);
            if (mapping != null) _mappings[key] = mapping;
            return mapping;
        }

        /// <summary>The OIDC standard scope-to-claim mapping (OIDC Core §5.4).</summary>
        public static readonly IReadOnlyDictionary<string, string[]> StandardScopeClaims =
            new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
            {
                ["profile"] = new[]
                {
                    "name", "family_name", "given_name", "middle_name", "nickname",
                    "preferred_username", "profile", "picture", "website", "gender",
                    "birthdate", "zoneinfo", "locale", "updated_at"
                },
                ["email"] = new[] { "email", "email_verified" },
                ["address"] = new[] { "address" },
                ["phone"] = new[] { "phone_number", "phone_number_verified" }
            };

        /// <summary>Identity claims for the ID token and /userinfo, filtered by granted scope.</summary>
        public async Task<Dictionary<string, object>> GetIdentityClaimsAsync(string subject, List<string> scopes)
        {
            var result = new Dictionary<string, object>();
            var user = await FindUserAsync(subject);
            if (user == null) return result;

            // One read of the catalogue (cached) instead of a query per granted scope.
            var catalogue = await ArkIdpCache.ScopesAsync(_ctx);
            var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var scope in scopes)
            {
                if (StandardScopeClaims.TryGetValue(scope, out var std))
                    foreach (var c in std) allowed.Add(c);

                var custom = catalogue.FirstOrDefault(s => s.name == scope);
                if (custom != null)
                    foreach (var c in custom.claims) allowed.Add(c);
            }

            void Add(string claim, object? value)
            {
                if (value == null) return;
                if (value is string s && string.IsNullOrWhiteSpace(s)) return;
                if (allowed.Contains(claim)) result[claim] = value;
            }

            Add("name", user.name);
            Add("preferred_username", user.email);
            Add("email", user.email);
            Add("email_verified", !(user.reset_mode ?? false));
            if (!string.IsNullOrWhiteSpace(user.name) && allowed.Contains("given_name"))
            {
                var parts = user.name.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length > 0) result["given_name"] = parts[0];
                if (parts.Length > 1 && allowed.Contains("family_name")) result["family_name"] = parts[^1];
            }
            // OIDC Core §5.1: a JSON number, seconds since the epoch. ArkUser.at is a UTC string
            // (yyyy-MM-ddTHH:mm:ss), and earlier releases passed it through as one. A value that does
            // not read as a date is left out rather than sent in the wrong type.
            var updatedAt = UpdatedAt(user.at);
            if (updatedAt != null) Add("updated_at", updatedAt.Value);

            return result;
        }

        /// <summary>
        /// <see cref="ArkUser.at"/> as Unix seconds, or null when it is empty or not a date. The
        /// stored value carries no zone and is written as UTC, so it is read as UTC.
        /// </summary>
        internal static long? UpdatedAt(string? at)
        {
            if (string.IsNullOrWhiteSpace(at)) return null;
            return DateTime.TryParse(at, System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal,
                    out var parsed)
                ? new DateTimeOffset(DateTime.SpecifyKind(parsed, DateTimeKind.Utc)).ToUnixTimeSeconds()
                : null;
        }

        /// <summary>The tenant's per-user-per-client authorization claim strings.</summary>
        public async Task<List<string>> GetAuthorizationClaimsAsync(string subject, string tenantId, ArkClient client)
        {
            var mapping = await FindMappingAsync(subject, tenantId, client);
            return mapping?.claims ?? new List<string>();
        }

        /// <summary>
        /// Whether the subject has an access mapping to this client — the same row
        /// <see cref="DataAccess.ValidateUserCreds"/> insists on at the password prompt.
        /// </summary>
        public async Task<bool> HasClientAccessAsync(string subject, string tenantId, ArkClient client)
        {
            return await FindMappingAsync(subject, tenantId, client) != null;
        }

        /// <summary>
        /// Validates the requested scopes against the catalogue and what the client is registered
        /// for. An unregistered scope is rejected rather than silently dropped, so a client never
        /// believes it holds authority it was not granted.
        /// </summary>
        public async Task<List<string>> ResolveScopesAsync(string? requested, ArkClient client)
        {
            var known = await ArkIdpCache.ScopesAsync(_ctx);
            var clientScopes = new HashSet<string>(client.EffectiveScopes, StringComparer.OrdinalIgnoreCase);

            var requestedList = (requested ?? "")
                .Split(' ', StringSplitOptions.RemoveEmptyEntries)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (requestedList.Count == 0)
            {
                var defaults = known.Where(s => s.is_default).Select(s => s.name)
                    .Where(s => clientScopes.Contains(s)).ToList();
                return defaults.Count > 0 ? defaults : clientScopes.Take(1).ToList();
            }

            if (requestedList.Any(scope => !clientScopes.Contains(scope)))
            {
                // Before refusing: a scope may have been added to the client through another
                // instance since this copy was read (ArkIdpCache.ClientIfChangedAsync).
                var fresh = await ArkIdpCache.ClientIfChangedAsync(_ctx, client);
                if (!ReferenceEquals(fresh, client))
                    clientScopes = new HashSet<string>(fresh.EffectiveScopes, StringComparer.OrdinalIgnoreCase);
            }
            foreach (var scope in requestedList)
            {
                if (!clientScopes.Contains(scope) && !Mcp.ArkMcpScopes.ImpliedBy(clientScopes, scope))
                    throw OAuthException.InvalidScope($"scope '{scope}' is not allowed for this client.");
            }
            return requestedList;
        }

        /// <summary>
        /// What is left of an earlier grant: the scopes the client is still registered for. One taken
        /// off the client went on being refreshed for as long as the session lasted.
        /// </summary>
        public async Task<List<string>> StillAllowedAsync(List<string> granted, ArkClient client)
        {
            static List<string> Of(List<string> scopes, ArkClient c)
            {
                var allowed = new HashSet<string>(c.EffectiveScopes, StringComparer.OrdinalIgnoreCase);
                return scopes.Where(s => allowed.Contains(s) || Mcp.ArkMcpScopes.ImpliedBy(allowed, s)).ToList();
            }
            var left = Of(granted, client);
            if (left.Count == granted.Count) return left;
            // Nothing is taken away on a copy that may be stale (ArkIdpCache.ClientIfChangedAsync).
            var fresh = await ArkIdpCache.ClientIfChangedAsync(_ctx, client);
            return ReferenceEquals(fresh, client) ? left : Of(granted, fresh);
        }

        /// <summary>Scopes advertised in discovery.</summary>
        public async Task<List<string>> GetSupportedScopesAsync()
        {
            var known = (await ArkIdpCache.ScopesAsync(_ctx)).Select(s => s.name).ToList();
            return known.Count > 0 ? known : DefaultScopes().Select(s => s.name).ToList();
        }

        /// <summary>Claims advertised in discovery.</summary>
        public async Task<List<string>> GetSupportedClaimsAsync()
        {
            var claims = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "at_hash", "c_hash", "azp", "sid"
            };
            foreach (var set in StandardScopeClaims.Values)
                foreach (var c in set) claims.Add(c);
            foreach (var s in await ArkIdpCache.ScopesAsync(_ctx))
                foreach (var c in s.claims) claims.Add(c);
            return claims.ToList();
        }

        /// <summary>
        /// Scopes that carry authority over the server rather than over a user's data. Only an
        /// operator grants them, by editing a client in the console: provisioning and dynamic
        /// registration refuse to register a client for one. Dynamic registration accepts any
        /// token holding <c>client.register</c> as an initial access token, so a client that
        /// could register itself for it could mint every client after it.
        /// </summary>
        public static readonly IReadOnlyList<string> PrivilegedScopes = new[] { "client.register", Mcp.ArkMcpScopes.Manage };

        /// <summary>The privileged scopes among <paramref name="scopes"/>.</summary>
        public static List<string> Privileged(IEnumerable<string> scopes) =>
            scopes.Where(s => PrivilegedScopes.Contains(s, StringComparer.OrdinalIgnoreCase)).ToList();

        /// <summary>The scope catalogue seeded into a new database.</summary>
        public static List<ArkScope> DefaultScopes() => new()
        {
            new ArkScope { name = "openid", display = "Sign you in", description = "Verify your identity.", is_default = true, require_consent = false, is_protocol = true },
            new ArkScope { name = "profile", display = "Your basic profile", description = "Your name and profile details.", is_default = true, claims = StandardScopeClaims["profile"].ToList() },
            new ArkScope { name = "email", display = "Your email address", description = "Your email address and whether it is verified.", is_default = true, claims = StandardScopeClaims["email"].ToList() },
            new ArkScope { name = "address", display = "Your address", description = "Your postal address.", claims = StandardScopeClaims["address"].ToList() },
            new ArkScope { name = "phone", display = "Your phone number", description = "Your phone number and whether it is verified.", claims = StandardScopeClaims["phone"].ToList() },
            new ArkScope { name = "offline_access", display = "Stay signed in", description = "Keep access when you are not using the app.", require_consent = true, is_protocol = true },
            // Machine-to-machine scope: what an initial access token must carry to create clients
            // through the RFC 7591 registration endpoint. Never a default — a client only holds it
            // if someone registered it for that client deliberately.
            new ArkScope { name = "client.register", display = "Register clients", description = "Create and manage client registrations.", is_protocol = true },
            // The MCP endpoints (MCP.md). Neither decides what the caller may reach — that is who
            // the token is for — only whether it may look, or also change what it reaches.
            new ArkScope { name = Mcp.ArkMcpScopes.Read, display = "Read through the identity server's MCP tools", description = "Look up what you may see: applications, people, access and settings. Changes nothing.", is_protocol = true },
            new ArkScope { name = Mcp.ArkMcpScopes.Manage, display = "Make changes through the identity server's MCP tools", description = "Change what you may administer: applications, people and their access.", is_protocol = true }
        };
    }
}
