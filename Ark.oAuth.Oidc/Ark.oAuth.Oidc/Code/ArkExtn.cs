using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Storage;
using System.Data.Common;
using System.Reflection;
using ark.net.util;

namespace Ark.oAuth.Oidc
{
    public class EmbeddedResourceUnpacker
    {
        /// <summary>
        /// Examines the Foundation DLL and creates files on disk for each of them
        /// </summary>
        /// <returns></returns>
        public async Task UnpackFiles(IWebHostEnvironment env)
        {
            // We only need to do this in Development mode.  The assumption being that the developer will have unpacked the correct Foundation
            // version and these files will be committed to source control etc, just like normal files
            if (!env.IsDevelopment()) return;

            var foundationAssembly = typeof(Ark.oAuth.Oidc.EmbeddedResourceUnpacker).GetTypeInfo().Assembly;
            var assemblyName = foundationAssembly.GetName().Name;

            // Iterate over each embedded resource
            var names = foundationAssembly.GetManifestResourceNames();
            foreach (var name in names)
            {
                // The Ark.WayMaker is served from the assembly by ArkSetupMiddleware, and its page
                // is a template: a loose copy under wwwroot would only be a broken duplicate.
                if (name.StartsWith(assemblyName + ".wwwroot.setup.", StringComparison.Ordinal)) continue;
                var ext = System.IO.Path.GetExtension(name);
                var filePath = System.IO.Path.GetFileNameWithoutExtension(name);
                // Embedded files are prefixed with the full namespace of the assembly, so your file is stored at wwwroot/foundation.css, then
                // Here, we strip the assembly name from the start - note the following '.' too
                filePath = filePath.Replace(assemblyName + ".", "");

                // Parse file path
                filePath = filePath.Replace('.', Path.DirectorySeparatorChar) + ext;

                // Reset files - order is important!!
                // filePath = this.ResetFileExtension(filePath, ".cshtml");
                // filePath = this.ResetFileExtension(filePath, ".min.css");
                // filePath = this.ResetFileExtension(filePath, ".css");
                // filePath = this.ResetFileExtension(filePath, ".d.ts");
                // filePath = this.ResetFileExtension(filePath, ".min.js");
                // filePath = this.ResetFileExtension(filePath, ".js");
                // filePath = this.ResetFileExtension(filePath, ".otf");
                // filePath = this.ResetFileExtension(filePath, ".eot");
                // filePath = this.ResetFileExtension(filePath, ".svg");
                // filePath = this.ResetFileExtension(filePath, ".ttf");
                // filePath = this.ResetFileExtension(filePath, ".woff");
                // filePath = this.ResetFileExtension(filePath, ".png");
                // filePath = this.ResetFileExtension(filePath, ".jpg");
                // filePath = this.ResetFileExtension(filePath, ".gif");
                // filePath = this.ResetFileExtension(filePath, ".ico");
                // filePath = this.ResetFileExtension(filePath, ".html");

                // Now prepend the root path of this application, on disk
                filePath = System.IO.Path.Combine(env.ContentRootPath, filePath);
                var directory = System.IO.Path.GetDirectoryName(filePath);
                System.IO.Directory.CreateDirectory(directory);
                // Copy
                using (var resource = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
                {
                    using (var file = new FileStream(filePath, FileMode.Create, FileAccess.ReadWrite))
                    {
                        resource.CopyTo(file);
                    }
                }
            }
        }

        /// <summary>
        /// Helper routine
        /// </summary>
        /// <param name="fileName"></param>
        /// <param name="requiredExtension"></param>
        /// <returns></returns>
        private string ResetFileExtension(string fileName, string requiredExtension)
        {
            var encodedExtension = requiredExtension.Replace(".", "\\");
            if (!fileName.EndsWith(encodedExtension)) return fileName;
            fileName = fileName.Substring(0, fileName.Length - encodedExtension.Length) + requiredExtension;
            return fileName;
        }
    }
    public static class ArkExtn
    {
        // Database initialisation only ever needs to happen once per process. Previously this
        // ran on every single request — opening a scope, querying pending migrations and
        // probing the connection before the real work could start.
        private static int _dataInitialized;
        private static readonly SemaphoreSlim BootstrapLock = new(1, 1);
        private static Exception? _bootstrapFailure;
        private static long _bootstrapFailedAt;

        public static void UseArkAuthData(this IApplicationBuilder builder)
        {
            // The Ark.WayMaker goes in front of the bootstrap: with no tenant or no database
            // configured there is nothing to bootstrap, and every request is the Ark.WayMaker's until
            // it has written the settings that change that. Configured, it passes everything on.
            builder.UseArkSetup();

            builder.Use(async (context, next) =>
            {
                if (Volatile.Read(ref _dataInitialized) != 0)
                {
                    await next();
                    return;
                }

                // Everyone waits for the one bootstrap. The first request used to take the latch
                // and every request that arrived while it worked was waved straight through — to a
                // database whose tables or columns were, at that moment, still being created. An
                // instance that starts under load receives hundreds of requests in that window.
                await BootstrapLock.WaitAsync(context.RequestAborted);
                try
                {
                    if (Volatile.Read(ref _dataInitialized) == 0)
                    {
                        // A bootstrap that has just failed is not tried again by each request in
                        // the queue behind it: they get the same answer for a few seconds, then
                        // the next one tries.
                        var failure = _bootstrapFailure;
                        if (failure != null && Environment.TickCount64 - Interlocked.Read(ref _bootstrapFailedAt) < 3000)
                            throw new Exception("Database initialization failed", failure);

                        using var scope = builder.ApplicationServices.CreateScope();
                        try
                        {
                            await BootstrapDatabaseAsync(scope.ServiceProvider, context);
                            _bootstrapFailure = null;
                            Interlocked.Exchange(ref _dataInitialized, 1);
                        }
                        catch (Exception ex)
                        {
                            // A bootstrap that threw has not happened. The latch stays open so a
                            // later request tries again once the cause is fixed — setting it would
                            // have the process serve requests against a database it never finished
                            // creating, failing later with errors that say nothing about the cause.
                            _bootstrapFailure = ex;
                            Interlocked.Exchange(ref _bootstrapFailedAt, Environment.TickCount64);
                            throw new Exception("Database initialization failed", ex);
                        }
                    }
                }
                finally
                {
                    BootstrapLock.Release();
                }
                await next();
            });
        }

        /// <summary>
        /// Records that the database has been bootstrapped by someone other than the middleware
        /// above — the Ark.WayMaker, which runs the same <see cref="BootstrapDatabaseAsync"/> with
        /// the values it collected and must not have the first request after it do it again.
        /// </summary>
        /// <summary>Whether this process has bootstrapped the database: its schema is complete from here on.</summary>
        internal static bool DataInitialized => Volatile.Read(ref _dataInitialized) != 0;

        internal static void MarkDataInitialized()
        {
            Interlocked.Exchange(ref _dataInitialized, 1);
            // The Ark.WayMaker may have looked at other databases on the way here; nothing read from
            // one of them may answer for the one it settled on.
            Protocol.ArkIdpCache.Reset();
        }

        /// <summary>
        /// Creates or updates the schema, seeds an empty database and runs the reconciliations.
        /// Once per process, from <see cref="UseArkAuthData"/> or from the Ark.WayMaker.
        /// </summary>
        /// <param name="services">A scope's provider: the data context and its services are scoped.</param>
        /// <param name="http">The current request, for the public address when <c>BaseUrl</c> is unset.</param>
        /// <param name="seed">
        /// What the Ark.WayMaker collected that configuration does not carry: the administrator's
        /// password, a signing key, a machine secret. Only consulted when the database is seeded.
        /// </param>
        internal static async Task BootstrapDatabaseAsync(IServiceProvider services, HttpContext? http, ArkSeedOverrides? seed = null)
        {
            var dbContext = services.GetRequiredService<ArkDataContext>();
            var creator = dbContext.GetService<IRelationalDatabaseCreator>();
            var conf = services.GetRequiredService<IConfiguration>();
            var ser = conf.GetSection("ark_oauth_server").Get<ArkAuthServerConfig>() ?? throw new ApplicationException("server config missing");
            if (dbContext.Database.GetPendingMigrations().Any())
            {
                dbContext.Database.Migrate();
            }
            // A database with no tables is as fresh as a missing one. This used to be
            // !CanConnect(), which only ever meant "the database is missing": a database
            // created beforehand for an account that may not create its own — the usual
            // arrangement on a managed PostgreSQL server — connected fine and was left
            // to the schema updater to fill. CanConnect() also swallows every error, so
            // a wrong password or a refused CONNECT was taken for a missing database too.
            // Nor is one that holds only another module's tables: see HasCoreTables.
            else if (!creator.Exists() || !creator.HasTables() || !ArkSchemaUpdater.HasCoreTables(dbContext))
            {
                CreateSchema(dbContext, creator);
            }

            // Schema updates for a database that already exists. Additive scripts
            // only, recorded so none of them runs twice, then whatever the entity
            // model has that the database still lacks — see ArkSchemaUpdater. This
            // used to be an operator's job after every upgrade, and skipping it left
            // the entities describing columns the tables did not have: the management
            // API then answered a bare 500 that named nothing. On a schema just
            // created it only records the scripts as a baseline. It runs before the
            // seed so a database left with old, empty tables is current before
            // anything is written to it.
            ApplySchemaUpdates(services);

            // Seeding is decided by the data, not the schema: a database without a
            // single tenant has never been seeded, whatever tables it has. It used to
            // be decided by the schema, so tables created any other way — by the
            // updater above, on a database the old CanConnect() test took for
            // initialised, or by a seed that failed after creating them — were never
            // seeded at all, and ReconcileMachineClient then inserted a client for a
            // tenant that did not exist: 23503, FK_clients_tenants_tenant_id. The
            // seed is one SaveChanges, so it either happens whole or is tried again on
            // the next start.
            if (!dbContext.tenants.Any())
                await SeedDatabase(services, ser, http, thumbprintKid: seed != null, seed: seed);
            // Tenants, but not the configured one: TenantId was changed after the
            // database was seeded. Every step below assumes that tenant, and the
            // first insert would fail on the foreign key without naming either value.
            else if (!string.IsNullOrWhiteSpace(ser.TenantId) && !dbContext.tenants.Any(t => t.tenant_id == ser.TenantId))
            {
                throw new ApplicationException(
                    $"ark_oauth_server:TenantId is '{ser.TenantId}', but this database has no tenant " +
                    "of that name. TenantId names the operator tenant the database was first seeded " +
                    "with; set it back to that value (tenant ids are compared case-sensitively).");
            }

            Reconcile(services);
        }

        /// <summary>
        /// Writes the first-run data: the operator tenant and its signing key, the admin console
        /// client, the machine client, the identity claims, the administrator account and the
        /// default service account, with the two access mappings that let them sign in.
        ///
        /// Pulled out of the bootstrap so a factory reset (<see cref="ArkDataTools"/>) seeds with
        /// exactly the same code a new database does — two copies of a seed drift, and a reset that
        /// produced a subtly different database from a fresh install would be worse than none.
        /// Assumes the tables are empty; the caller decides that. One SaveChanges, so it either
        /// happens whole or not at all.
        /// </summary>
        /// <param name="http">
        /// The current request, used for the public address only when <c>BaseUrl</c> is unset.
        /// </param>
        /// <param name="thumbprintKid">
        /// Name the signing key by its thumbprint rather than by the tenant id. A new database uses
        /// the tenant id, for clients configured against the pre-JWKS layout. A reset must not: the
        /// previous key had that kid too, and a relying party holding a cached JWKS finds the kid it
        /// knows, never refetches, and fails every signature — the host's own console first.
        /// </param>
        /// <param name="seed">
        /// Values from the Ark.WayMaker that take precedence over configuration. Null for a
        /// configuration-driven install, which is everything that existed before the Ark.WayMaker.
        /// </param>
        internal static async Task SeedDatabase(IServiceProvider services, ArkAuthServerConfig ser, HttpContext? http, bool thumbprintKid = false, ArkSeedOverrides? seed = null)
        {
            var dbContext = services.GetRequiredService<ArkDataContext>();
            // A reset (thumbprintKid, no seed) is an operator asking to start over, and is told which
            // password that leaves. Anything else that finds an Ark.WayMaker's server empty was not asked for.
            var setUpByWayMaker = seed == null && !thumbprintKid
                && services.GetRequiredService<IConfiguration>().GetSection("ark_setup").Exists();
            var admin = ResolveAdminUser(ser, seed?.AdminPassword, allowDefaultPw: !setUpByWayMaker);
            var util = services.GetRequiredService<ArkUtil>();
            // Signing keys are generated here, in this process, unless the Ark.WayMaker brought one —
            // generated there with the same call, or imported. They used to be fetched from an
            // external HTTPS service, which put the tenant's private key on the wire and on
            // someone else's machine.
            var (publicKey, privateKey) = seed?.SigningKey ?? Protocol.ArkCrypto.GenerateRsaKeyPair();
            var baseurl = !string.IsNullOrEmpty(ser.BaseUrl)
                ? ser.BaseUrl
                : http != null
                    ? $"{http.Request.Scheme}://{http.Request.Host}"
                    : throw new ApplicationException("ark_oauth_server:BaseUrl is not set and there is no request to derive it from.");
            var domain = new Uri(baseurl).Host;
            // Every URL registered below has to be built from the same public root
            // the client will actually call back to, BasePath included.
            var approot = Protocol.ArkOidcEndpoints.PublicRoot(
                new ArkAuthServerConfig { BaseUrl = baseurl, BasePath = ser.BasePath });
            //1st time -> create client for server to manage users
            var tt = new ArkTenant()
            {
                tenant_id = ser.TenantId,
                name = ser.TenantId,
                display = string.IsNullOrWhiteSpace(seed?.TenantDisplay) ? $"{ser.TenantId} Admin Console" : seed!.TenantDisplay!,
                audience = $"{baseurl}/ark/oauth/v1/aud",
                issuer = $"{baseurl}/ark/oauth/v1/iss",
                expire_mins = 480,
                rsa_private = privateKey,
                rsa_public = publicKey,
                at = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss")
            };
            dbContext.tenants.Add(tt);
            dbContext.signing_keys.Add(new ArkSigningKey()
            {
                // kid == tenant_id keeps tokens verifiable by clients that were
                // configured against the pre-JWKS key layout
                kid = thumbprintKid ? Protocol.ArkCrypto.ComputeKid(publicKey) : ser.TenantId,
                tenant_id = ser.TenantId,
                alg = "RS256",
                usage = "sig",
                public_key = publicKey,
                private_key = privateKey,
                status = "active",
                created_at = DateTime.UtcNow
            });
            // No scopes here: ReconcileScopeCatalogue adds the missing ones below,
            // and a database that reached this point unseeded may already hold them.
            var cll = new ArkClient()
            {
                tenant_id = ser.TenantId,
                client_id = $"{ser.TenantId}_client", //same as server id
                // the name the sign-in page shows: "to continue to …"
                display = string.IsNullOrWhiteSpace(seed?.TenantDisplay) ? $"{ser.TenantId} Client App (Display)" : seed!.TenantDisplay!,
                domain = $"{domain}",
                expire_mins = 480,
                name = $"{ser.TenantId} name",
                redirect_relative = $"{(ser.BasePath.AnyNull() ? "" : $"/{ser.BasePath}")}/oauth/{ser.TenantId}/v1/server/{ser.TenantId}_client/manage",
                //redirect_relative = $"/auth/oauth/{ser.TenantId}/v1/server/{{0}}/manage",
                redirect_url = $"{approot}/oauth/{ser.TenantId}/v1/client/{ser.TenantId}_client/callback",
                logout_url = $"{approot}/oauth/{ser.TenantId}/v1/client/{ser.TenantId}_client/logoff",
                at = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss"),

                // standard registration metadata for the admin console client.
                // It runs in a browser, so it is public and must use PKCE.
                client_name = string.IsNullOrWhiteSpace(seed?.TenantDisplay) ? $"{ser.TenantId} Admin Console" : seed!.TenantDisplay!,
                client_logo = string.IsNullOrWhiteSpace(seed?.ConsoleLogo) ? null : seed!.ConsoleLogo,
                application_type = "web",
                token_endpoint_auth_method = "none",
                require_pkce = true,
                refresh_token_rotation = true,
                is_active = true,
                grant_types = new List<string>() { "authorization_code", "refresh_token" },
                response_types = new List<string>() { "code" },
                scopes = new List<string>() { "openid", "profile", "email", "offline_access" },
                redirect_uris = new List<string>()
                {
                    // the v1 callback, kept so existing deployments keep working
                    $"{approot}/oauth/{ser.TenantId}/v1/client/{ser.TenantId}_client/callback",
                    // the standard callback used by the ASP.NET Core OIDC handler
                    $"{approot}/signin-oidc"
                },
                post_logout_redirect_uris = new List<string>()
                {
                    $"{approot}/oauth/{ser.TenantId}/v1/client/{ser.TenantId}_client/logoff",
                    $"{approot}/signout-callback-oidc"
                }
            };
            dbContext.clients.Add(cll);
            var machine = BuildMachineClient(ser.TenantId, domain);
            // The Ark.WayMaker's generated secret goes straight into the database as a hash. It is
            // shown to the operator once and never written to the settings file.
            if (!string.IsNullOrWhiteSpace(seed?.MachineClientSecret))
                machine.client_secret_hash = Protocol.ArkCrypto.HashSecret(seed!.MachineClientSecret!);
            dbContext.clients.Add(machine);
            var lls = new List<string>()
            {
                "sub",
                "iss",
                "aud",
                "exp",
                "iat",
                "name",
                "family_name",
                "given_name",
                "email",
                "email_verified",
                "gender",
                "phone_number",
                "address"
            };
            var existingClaims = dbContext.claims.Select(c => c.key).ToList();
            foreach (var item in lls.Where(k => !existingClaims.Contains(k)))
            {
                dbContext.claims.Add(new ArkClaim() { key = item, display = item });
            }
            //admin user — credentials come from configuration, see ResolveAdminUser
            dbContext.users.Add(new ArkUser()
            {
                //claims = lls,
                at = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss"),
                //client_id = $"{ser.TenantId}_client",
                email = admin.Username,
                emailed = false,
                hash_pw = util.HashPasswordPBKDF2(admin.Password),
                reset_mode = false,
                type = "user",
                name = admin.Name
            });
            dbContext.user_client_claims.Add(new ArkUserClientClaim()
            {
                claims = lls,
                at = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss"),
                client_id = $"{cll.id}",
                tenant_id = $"{ser.TenantId}",
                // no mapping row for this client means the admin cannot sign in to
                // the console at all — the username here has to be the seeded one
                email = admin.Username
            });
            var ts = services.GetRequiredService<TokenServer>();
            //service user service_user
            dbContext.users.Add(new ArkUser()
            {
                //claims = lls,
                at = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss"),
                //client_id = $"{ser.TenantId}_client",
                email = $"service_account_{ser.TenantId}",
                emailed = false,
                // the token's digest, not the token: it is shown to nobody here, and regenerating
                // from the console is what hands one out
                hash_pw = ArkUtil.ServiceTokenDigest((await ts.BuildAsymmetric_AccessToken(tt, new System.Security.Claims.Claim[] { new System.Security.Claims.Claim("service_role", "service_role"), new System.Security.Claims.Claim("jti", Protocol.ArkCrypto.RandomToken(16)) }, 525600)).Item1),
                reset_mode = false,
                type = "service",
                name = "Service Account (Default)"
            });
            dbContext.user_client_claims.Add(new ArkUserClientClaim()
            {
                claims = new List<string>() { "service_role" },
                at = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss"),
                client_id = $"{cll.id}",
                tenant_id = $"{ser.TenantId}",
                email = $"service_account_{ser.TenantId}"
            });
            dbContext.SaveChanges();
        }

        /// <summary>
        /// The start-up reconciliations, in their start-up order. Each adds only what is missing
        /// and never overwrites an operator's edit, so running them again after an import or a
        /// reset is safe — and necessary, because the imported console client carries the
        /// callback URLs of the server it was exported from.
        /// </summary>
        internal static void Reconcile(IServiceProvider services)
        {
            ReconcileAdminConsoleClient(services);
            ReconcileScopeCatalogue(services);
            ReconcileMachineClient(services);
            ReconcileMachineSecret(services);
        }

        /// <summary>
        /// Gives the machine client the secret named by
        /// <c>ark_oauth_server:Management:MachineClientSecret</c>, when one is configured.
        ///
        /// Runs here, inside the bootstrap, because this is the first point at which both the
        /// schema and the machine client are guaranteed to exist — a host applying it from its
        /// own start-up code reads a database the bootstrap has not created yet. Skipped when the
        /// stored hash already matches, so an unchanged setting writes nothing; a changed one
        /// rotates the credential on the next start. Unset, an existing secret is left alone.
        /// </summary>
        private static void ReconcileMachineSecret(IServiceProvider services)
        {
            var conf = services.GetRequiredService<IConfiguration>();
            var ser = conf.GetSection("ark_oauth_server").Get<ArkAuthServerConfig>();
            var secret = ser?.Management?.ConfiguredMachineClientSecret;
            if (ser == null || secret == null || string.IsNullOrWhiteSpace(ser.TenantId)) return;

            // This value is the operator's authority in a string. A short one is refused loudly
            // rather than applied, for the same reason an unset admin password stops the seed.
            if (secret.Length < ArkManagementConfig.MinMachineClientSecretLength)
                throw new ApplicationException(
                    $"ark_oauth_server:Management:MachineClientSecret is shorter than " +
                    $"{ArkManagementConfig.MinMachineClientSecretLength} characters. It authenticates as the " +
                    "operator, so use a long random value (openssl rand -base64 32), or unset it.");

            var dbContext = services.GetRequiredService<ArkDataContext>();
            var clientId = ArkManagementAuth.MachineClientId(ser.TenantId);
            var client = dbContext.clients.FirstOrDefault(c => c.tenant_id == ser.TenantId && c.client_id == clientId);
            if (client == null || Protocol.ArkCrypto.VerifySecret(secret, client.client_secret_hash)) return;

            client.client_secret_hash = Protocol.ArkCrypto.HashSecret(secret);
            client.client_secret_expires_at = null;
            dbContext.SaveChanges();

            services.GetRequiredService<DataAccess>().Log("client_secret_reset", clientId,
                "machine client secret set from configuration", "source: ark_oauth_server:Management:MachineClientSecret");
        }

        /// <summary>
        /// Resolves the administrator account to seed from <c>ark_oauth_server:AdminUser</c>.
        ///
        /// The password is the one value with no default. It used to be the literal "admin",
        /// compiled in beside the username — every deployment of this server therefore started
        /// with the same credentials on the one account that administers every tenant, and the
        /// only thing standing between a fresh install and a stranger was whether anyone had
        /// read the release notes. Refusing to seed is louder than seeding something guessable:
        /// this runs only while the database has no tenant, so the message lands in front of
        /// whoever is installing the server rather than months later, and the next start after
        /// the password is set seeds the database it left unseeded.
        ///
        /// <c>DefaultPw</c> is accepted as the fallback because it already means "the initial
        /// password for an account created without one", which is exactly what this is.
        /// </summary>
        /// <param name="ser">The <c>ark_oauth_server</c> section.</param>
        /// <param name="password">
        /// A password from the Ark.WayMaker, which wins over anything in configuration: setup adds it
        /// to <c>settings.json</c> only after the database has been seeded with it.
        /// </param>
        /// <param name="allowDefaultPw">
        /// Whether <c>DefaultPw</c> will do. Not on a server the Ark.WayMaker set up: it collected a password
        /// for the administrator and this one for everybody new, so an install cut short, or a second
        /// instance that read the settings first, gave the administrator the one everybody is told.
        /// </param>
        internal static (string Username, string Password, string Name) ResolveAdminUser(ArkAuthServerConfig ser, string? password = null, bool allowDefaultPw = true)
        {
            var cfg = ser.AdminUser ?? new ArkAdminUserConfig();

            var username = string.IsNullOrWhiteSpace(cfg.Username) ? "admin" : cfg.Username.Trim();
            var name = string.IsNullOrWhiteSpace(cfg.Name) ? "Admin User" : cfg.Name.Trim();
            password = Configured(password) ?? Configured(cfg.Password) ?? (allowDefaultPw ? Configured(ser.DefaultPw) : null);

            if (string.IsNullOrWhiteSpace(password) && !allowDefaultPw)
                throw new ApplicationException(
                    $"this server was set up by the Ark.WayMaker, its database holds no tenant, and no password is configured for the administrator account '{username}', " +
                    "so the database cannot be seeded. Restore the database, or set 'ark_oauth_server:AdminUser:Password' " +
                    "(ark_oauth_server__AdminUser__Password) to start with an empty one. 'ark_oauth_server:DefaultPw' is not used for the administrator here.");
            if (string.IsNullOrWhiteSpace(password))
                throw new ApplicationException(
                    $"no password is configured for the administrator account '{username}', so the " +
                    "database cannot be seeded. Set 'ark_oauth_server:AdminUser:Password' (or " +
                    "'ark_oauth_server:DefaultPw'); a value still left as a '<<placeholder>>' counts " +
                    "as unset. Prefer a secret store or an environment variable — " +
                    "ark_oauth_server__AdminUser__Password — over appsettings.json. This server no " +
                    "longer falls back to seeding a well-known 'admin' / 'admin' account.");

            return (username, password, name);
        }

        /// <summary>
        /// A configured secret, or null when the setting is empty or still holds one of the
        /// <c>&lt;&lt;placeholder&gt;&gt;</c> markers the sample configuration files ship with.
        /// Treating <c>&lt;&lt;change-me&gt;&gt;</c> as a real password would put a value published
        /// in this repository on the administrator account of anyone who ran the sample unedited.
        /// </summary>
        private static string? Configured(string? value)
        {
            var trimmed = (value ?? "").Trim();
            if (trimmed.Length == 0) return null;
            return trimmed.StartsWith("<<") && trimmed.EndsWith(">>") ? null : value;
        }

        /// <summary>
        /// Creates the database if it does not exist yet, then its tables — what
        /// <c>EnsureCreated</c> does, with the two refusals a restricted PostgreSQL account meets
        /// turned into messages that name the real cause.
        ///
        /// Creating a database is the one step here that needs more than the database's own
        /// privileges: Npgsql runs CREATE DATABASE from the maintenance database, so an account
        /// limited to its own database is refused with <c>42501: permission denied for database
        /// "postgres"</c> — a database nobody configured. That step is only reached when the
        /// configured database was not found, and on PostgreSQL that is usually its name's case:
        /// an unquoted <c>CREATE DATABASE CMS_Auth</c> stores <c>cms_auth</c>, which a connection
        /// string naming <c>CMS_Auth</c> does not find.
        ///
        /// Creating the tables can be refused too: from PostgreSQL 15 the public schema no longer
        /// lets every account create in it, only the database's owner.
        /// </summary>
        private static void CreateSchema(ArkDataContext dbContext, IRelationalDatabaseCreator creator)
        {
            var database = dbContext.Database.GetDbConnection().Database;
            if (!creator.Exists())
            {
                try
                {
                    creator.Create();
                }
                catch (DbException ex) when (ex.SqlState == "42501")
                {
                    throw new ApplicationException(
                        $"database '{database}' does not exist on the server, and this account may not " +
                        "create databases. Create it beforehand and grant this account access to it. If it " +
                        "does exist, compare the exact spelling: PostgreSQL database names are case-sensitive, " +
                        "and CREATE DATABASE without quotes stores the name in lower case.", ex);
                }
            }
            try
            {
                creator.CreateTables();
            }
            catch (DbException ex) when (ex.SqlState == "42501")
            {
                throw new ApplicationException(
                    $"this account may not create tables in database '{database}'. From PostgreSQL 15 the " +
                    "public schema accepts new tables only from the database's owner: make this account the " +
                    "owner (ALTER DATABASE … OWNER TO …), or GRANT USAGE, CREATE ON SCHEMA public TO it.", ex);
            }
        }

        /// <summary>
        /// The machine-to-machine client: <c>client_credentials</c> only, no user, no redirect.
        ///
        /// It is created without a secret, so it cannot authenticate until an operator presses
        /// <b>Regenerate secret</b> on it in the admin console. That is the point — a secret
        /// seeded in source would be the same secret on every deployment of this server, and a
        /// client that can mint tokens is exactly the wrong place to keep a well-known default.
        /// </summary>
        internal static ArkClient BuildMachineClient(string tenantId, string domain) => new()
        {
            tenant_id = tenantId,
            client_id = $"{tenantId}_machine",
            display = $"{tenantId} Machine Client (Display)",
            name = $"{tenantId} machine",
            client_name = $"{tenantId} Machine-to-Machine",
            domain = domain,
            expire_mins = 60,
            at = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss"),

            application_type = "web",
            // confidential: the client_credentials grant has no user to authenticate, so the
            // secret is the whole of the client's identity
            token_endpoint_auth_method = "client_secret_post",
            require_pkce = false,
            is_active = true,
            grant_types = new List<string> { "client_credentials" },
            response_types = new List<string>(),
            // client.register is what an initial access token needs to create clients through
            // the RFC 7591 endpoint; drop it if you do not use dynamic registration
            scopes = new List<string> { "client.register" },
            redirect_uris = new List<string>(),
            post_logout_redirect_uris = new List<string>(),
            redirect_url = "",
            logout_url = ""
        };

        /// <summary>
        /// Creates the machine client on a database that predates it.
        ///
        /// Seeding only runs when the database is created, so an existing deployment would
        /// otherwise have no client_credentials client at all. The record it adds cannot obtain a
        /// token until someone gives it a secret, so adding it is inert.
        /// </summary>
        private static void ReconcileMachineClient(IServiceProvider services)
        {
            var conf = services.GetRequiredService<IConfiguration>();
            var ser = conf.GetSection("ark_oauth_server").Get<ArkAuthServerConfig>();
            if (ser == null || string.IsNullOrWhiteSpace(ser.TenantId)) return;

            var dbContext = services.GetRequiredService<ArkDataContext>();
            var clientId = $"{ser.TenantId}_machine";
            if (dbContext.clients.Any(c => c.tenant_id == ser.TenantId && c.client_id == clientId)) return;

            var domain = Uri.TryCreate(ser.BaseUrl, UriKind.Absolute, out var baseUri) ? baseUri.Host : "";
            dbContext.clients.Add(BuildMachineClient(ser.TenantId, domain));
            dbContext.SaveChanges();
        }

        /// <summary>
        /// Adds scopes this version knows about that an older database was never seeded with.
        ///
        /// The catalogue is written once, when the database is created, so a scope introduced
        /// later — <c>client.register</c>, say — simply does not exist on an existing deployment,
        /// and every request for it is rejected with `invalid_scope` for a reason nothing in the
        /// error explains. Only missing rows are inserted; an operator's edits to an existing
        /// scope are never overwritten.
        /// </summary>
        private static void ReconcileScopeCatalogue(IServiceProvider services)
        {
            var dbContext = services.GetRequiredService<ArkDataContext>();
            var existing = dbContext.scopes.Select(s => s.name).ToList();
            var missing = Protocol.ArkClaimsService.DefaultScopes()
                .Where(s => !existing.Contains(s.name, StringComparer.OrdinalIgnoreCase))
                .ToList();
            if (missing.Count == 0) return;

            dbContext.scopes.AddRange(missing);
            dbContext.SaveChanges();
        }

        /// <summary>
        /// Runs the schema scripts this build needs and the database has not had yet.
        ///
        /// Reported through the audit trail rather than thrown away, because "the console shows
        /// no users" and "00004 was never run" have to be connectable after the fact. A failure
        /// is fatal for the bootstrap on purpose: the alternative is a process serving requests
        /// against a schema its entities do not match, which is the exact failure this removes.
        /// </summary>
        private static void ApplySchemaUpdates(IServiceProvider services)
        {
            var da = services.GetRequiredService<DataAccess>();
            try
            {
                var result = ArkSchemaUpdater.Apply(services.GetRequiredService<ArkDataContext>());
                if (result.Applied.Count > 0)
                    da.Log("schema_update", string.Join(", ", result.Applied),
                        $"{result.Applied.Count} schema script(s) applied", "");
                if (result.Added.Count > 0)
                    da.Log("schema_sync", string.Join(", ", result.Added),
                        $"{result.Added.Count} table(s)/column(s) added from the entity model", "");
                if (result.Baselined.Count > 0)
                    da.Log("schema_baseline", string.Join(", ", result.Baselined),
                        "schema already current; scripts recorded without running", "");
                if (result.Indexed.Count > 0)
                    da.Log("schema_index", string.Join(", ", result.Indexed),
                        $"{result.Indexed.Count} index(es) created on existing tables", "");
                // Not fatal — the server runs without an index, only slower — but it has to be
                // findable, and the trace may be off: straight to the host's log as well.
                foreach (var warning in result.IndexWarnings)
                {
                    da.Log("schema_index_skipped", warning, "an index could not be created; lookups on it read the whole table", "", "warn");
                    Console.WriteLine($"Ark IdP: index not created - {warning}");
                }
            }
            catch (Exception ex)
            {
                da.LogError(ex, "schema_update", "ArkSchemaUpdater.Apply", "schema update failed");
                throw;
            }
        }

        /// <summary>
        /// Keeps the admin console client's own callback URLs in step with the configured
        /// BaseUrl / BasePath.
        ///
        /// The console signs in through this same server, so its registration has to match the
        /// redirect_uri the OIDC handler actually sends. Those URLs are seeded once at database
        /// creation, which means a database created under a different BaseUrl — or before the
        /// standard callbacks were seeded with BasePath at all — leaves the console unable to
        /// sign in, failing with `invalid_request: redirect_uri does not match a registered
        /// value`. Adding the missing entries on start-up removes a footgun that is otherwise
        /// only fixable by hand-editing the database.
        ///
        /// Only the two entries this server owns are added. Anything an operator registered by
        /// hand is left alone.
        /// </summary>
        private static void ReconcileAdminConsoleClient(IServiceProvider services)
        {
            var conf = services.GetRequiredService<IConfiguration>();
            var ser = conf.GetSection("ark_oauth_server").Get<ArkAuthServerConfig>();
            if (ser == null || string.IsNullOrWhiteSpace(ser.TenantId) || string.IsNullOrWhiteSpace(ser.BaseUrl)) return;

            var dbContext = services.GetRequiredService<ArkDataContext>();
            var clientId = $"{ser.TenantId}_client";
            var client = dbContext.clients.FirstOrDefault(c => c.tenant_id == ser.TenantId && c.client_id == clientId);
            if (client == null) return;

            var approot = Protocol.ArkOidcEndpoints.PublicRoot(ser);

            var expected = new[]
            {
                $"{approot}/oauth/{ser.TenantId}/v1/client/{clientId}/callback",
                $"{approot}/signin-oidc"
            };
            var expectedLogout = new[]
            {
                $"{approot}/oauth/{ser.TenantId}/v1/client/{clientId}/logoff",
                $"{approot}/signout-callback-oidc"
            };

            var changed = false;

            var redirects = client.EffectiveRedirectUris.ToList();
            foreach (var uri in expected)
            {
                if (redirects.Contains(uri, StringComparer.OrdinalIgnoreCase)) continue;
                redirects.Add(uri);
                changed = true;
            }

            var logouts = client.EffectivePostLogoutRedirectUris.ToList();
            foreach (var uri in expectedLogout)
            {
                if (logouts.Contains(uri, StringComparer.OrdinalIgnoreCase)) continue;
                logouts.Add(uri);
                changed = true;
            }

            if (!changed) return;

            client.redirect_uris = redirects;
            client.post_logout_redirect_uris = logouts;
            dbContext.SaveChanges();
        }
        //all server config is taken from database
        public static void AddArkOidcServer(this IServiceCollection services, IWebHostEnvironment environment)
        {
            var unpack = new EmbeddedResourceUnpacker();
            var task = unpack.UnpackFiles(environment);
            Task.WaitAll(task);
            services.AddDbContext<ArkDataContext>();
            // The audit trail is written in batches, off the request path — see ArkAuditWriter.
            services.AddSingleton<ArkAuditWriter>();
            services.AddHostedService(sp => sp.GetRequiredService<ArkAuditWriter>());
            // The same trail, structured, to an ARK-RAPID Watch node — when ark_oauth_server:Watch
            // names one. Until then this is an object that answers "no" (see ArkWatchAudit). The
            // accessor is how an event learns the caller's address and who is signed in.
            services.AddHttpContextAccessor();
            // Where the operator can move it to at run time: the console's Audit trail page,
            // kept in the database so that every instance follows (see ArkWatchConsoleSettings).
            services.AddSingleton<ArkWatchConsoleSettings>();
            services.AddSingleton<ArkWatchAudit>();
            services.AddHostedService<ArkWatchLifetime>();
            services.AddScoped<DataAccess>();
            services.AddScoped<TokenServer>();
            services.AddSingleton<ArkUtil>();
            services.AddScoped<Onboard>();
            services.AddScoped<ArkProvisioning>();
            services.AddScoped<ArkDataTools>();

            // standard OAuth 2.1 / OIDC protocol services
            services.AddMemoryCache();
            // Server-side fetches of client-registered URLs (jwks_uri) and back-channel logout
            // POSTs. No redirects: a 3xx counts as a failure, as ArkBackChannelLogout already
            // assumed, and a 307/308 can no longer re-POST a logout token to wherever a client's
            // endpoint points. And a ceiling on what is read: a JWKS is a few KB.
            services.AddHttpClient("ark-oidc", c =>
                {
                    c.Timeout = TimeSpan.FromSeconds(10);
                    c.MaxResponseContentBufferSize = 256 * 1024;
                })
                .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });
            services.AddHostedService<Protocol.ArkGrantCleanupService>();
            services.AddScoped<Protocol.ArkKeyService>();
            services.AddScoped<Protocol.ArkClaimsService>();
            services.AddScoped<Protocol.ArkTokenService>();
            services.AddScoped<Protocol.ArkGrantStore>();
            services.AddScoped<Protocol.ArkAgentTokens>();
            services.AddScoped<Protocol.ArkClientAuthenticator>();
            services.AddScoped<Protocol.ArkBackChannelLogout>();
            // the MCP endpoints: see MCP.md
            services.AddScoped<Mcp.ArkMcpAuth>();

            // browser clients (SPAs) redeem their code from the page itself, so the token and
            // userinfo endpoints need a CORS policy — see ark_oauth_server:Oidc:CorsOrigins
            services.AddCors();
            services.AddSingleton<Microsoft.Extensions.Options.IConfigureOptions<Microsoft.AspNetCore.Cors.Infrastructure.CorsOptions>,
                ArkCorsConfigurator>();
            ArkCorsPolicyProvider.Register(services);

            // the management API answers only to the operator — see ArkManagementAuth
            services.AddArkManagementAuth();

            // The onboarding agent: the Ark.WayMaker's other way in, a conversation. It has work only
            // while the server is unconfigured; on one that is set up nothing of it is built (AgentGate).
            Ark.Agents.TenantOnboarding.ArkOnboardingAgentExtensions.AddBuiltIn(services);

            // the interactive endpoints render Razor views shipped inside this package
            services.AddControllersWithViews();
            services.AddAntiforgery(o => o.Cookie.Name = "ark_idp_csrf");

            // One data-protection key ring for every instance, kept in the database, unless the
            // host has arranged its own — see ArkKeyRingConfigurator. Without a shared ring the
            // sign-in form drawn by one instance is refused by the next.
            services.AddDataProtection();
            services.AddSingleton<Microsoft.Extensions.Options.IPostConfigureOptions<Microsoft.AspNetCore.DataProtection.KeyManagement.KeyManagementOptions>,
                ArkKeyRingConfigurator>();
        }

        /// <summary>
        /// Enables the CORS middleware for the endpoints marked with
        /// <c>[EnableCors(ArkCors.PolicyName)]</c>.
        ///
        /// Call it after <c>UseRouting</c> and before <c>UseAuthorization</c>: the middleware
        /// reads the policy off the selected endpoint, so with no endpoint selected yet it has
        /// nothing to apply, and after authorization has run a rejected preflight never gets its
        /// headers. A cross-origin token request that arrives without these headers fails in the
        /// browser rather than at the server, which makes it look like the client is misconfigured.
        /// </summary>
        public static void UseArkOidcCors(this IApplicationBuilder builder) => builder.UseCors();
    }

    /// <summary>
    /// Builds the browser policy from configuration.
    ///
    /// Done as an <c>IConfigureOptions</c> rather than inline in <c>AddArkOidcServer</c> so the
    /// policy can read <c>IConfiguration</c> out of the container — the registration method takes
    /// only the environment, and hosts should not have to pass configuration twice.
    /// </summary>
    internal sealed class ArkCorsConfigurator
        : Microsoft.Extensions.Options.IConfigureOptions<Microsoft.AspNetCore.Cors.Infrastructure.CorsOptions>
    {
        private readonly IConfiguration _configuration;

        public ArkCorsConfigurator(IConfiguration configuration) => _configuration = configuration;

        public void Configure(Microsoft.AspNetCore.Cors.Infrastructure.CorsOptions options)
        {
            var origins = (_configuration.GetSection("ark_oauth_server:Oidc:CorsOrigins").Get<string[]>()
                    ?? Array.Empty<string>())
                .Where(o => !string.IsNullOrWhiteSpace(o))
                .Select(o => o.Trim().TrimEnd('/'))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();

            options.AddPolicy(Protocol.ArkCors.PolicyName, policy =>
            {
                if (origins.Length == 0)
                {
                    // Configured with no origins means cross-origin access is off, not open.
                    policy.SetIsOriginAllowed(_ => false);
                    return;
                }

                policy
                    .WithOrigins(origins)
                    .WithMethods("GET", "POST", "OPTIONS")
                    // the last three are what an MCP client in a browser sends with every request
                    .WithHeaders("Authorization", "Content-Type", "Accept", "Mcp-Protocol-Version", "Mcp-Method", "Mcp-Name")
                    // the reason a 401 from /userinfo is legible in a browser console
                    .WithExposedHeaders("WWW-Authenticate")
                    .SetPreflightMaxAge(TimeSpan.FromMinutes(10));

                // Deliberately no AllowCredentials(). A browser client authenticates with a bearer
                // token in the Authorization header; letting it send cookies cross-origin would
                // put the server's own session cookie on requests it did not initiate.
            });
        }
    }
    public static class ExtnUtil
    {
        public static byte[] ToByteArray(this string x) => Convert.FromBase64String(x);
        public static string ToHex(this byte[] x) => BitConverter.ToString(x).Replace("-", "").ToLower();
    }
}
