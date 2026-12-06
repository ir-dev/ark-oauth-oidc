using Ark.oAuth.Oidc.Support;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Ark.oAuth.Oidc
{
    /// <summary>
    /// Ark Support over HTTP: the API behind the console's Support page (<c>/{tenant}/admin/support</c>).
    ///
    /// Paste what was seen (an error message, the address in the address bar, a log line) and get the
    /// known issues it fits, each with its cause, a way to confirm it and the fix, from the lexicon
    /// this server carries (<see cref="ArkSupport"/>). Name a client, and what the server can see
    /// about its registration comes with it (<see cref="ArkIdpSupport"/>).
    ///
    /// Behind the same policy as the rest of the management API (<see cref="ArkManagementAuth"/>).
    /// Nothing here changes anything, and what is pasted is matched in memory and never stored or
    /// logged: it is often a URL with an authorization code in it. Responses are
    /// <c>{ error, code, msg, data }</c>.
    /// </summary>
    [Authorize(Policy = ArkManagementAuth.PolicyName)]
    [Route("api/oauth/v1/support")]
    [ApiController]
    public class ArkSupportController : ControllerBase
    {
        private const int MaxText = 20000;

        private ArkDataContext Db => HttpContext.RequestServices.GetRequiredService<ArkDataContext>();
        private string? BaseUrl => Protocol.ArkConfigSnapshot.Server(HttpContext.RequestServices.GetRequiredService<IConfiguration>())?.BaseUrl;

        public sealed class DiagnoseRequest
        {
            /// <summary>What was seen, word for word.</summary>
            public string? text { get; set; }
            public int? status { get; set; }
            /// <summary>server, dotnet, python, node, browser or rust.</summary>
            public string? library { get; set; }
            /// <summary>Optional: the client it happened with, to have its registration checked too.</summary>
            public string? tenant_id { get; set; }
            public string? client_id { get; set; }
        }

        /// <summary>Every skill: id, title and where it applies. The page's list, and an agent's index.</summary>
        [HttpGet("skills")]
        public IActionResult Skills() => Ok(new
        {
            error = false, code = "skills", msg = $"{ArkSupport.Skills.Count} known issues.",
            data = new
            {
                lexicon_version = ArkSupport.LexiconVersion, updated = ArkSupport.LexiconUpdated,
                skills = ArkSupport.Skills.Select(s => new { id = s.Id, title = s.Title, area = s.Area, side = s.Side, severity = s.Severity, libraries = s.Libraries, looks_like = s.LooksLike })
            }
        });

        /// <summary>One skill in full, as the lexicon holds it.</summary>
        [HttpGet("skills/{id}")]
        public IActionResult Skill([FromRoute] string id)
        {
            var skill = ArkSupport.Skill(id);
            return skill == null
                ? NotFound(new { error = true, code = "unknown_skill", msg = $"there is no skill '{id}'." })
                : new JsonResult(new { error = false, code = "skill", msg = skill.Title, data = skill }, ArkSupport.Json);
        }

        /// <summary>The lexicon file itself, for a tool that wants all of it.</summary>
        [HttpGet("lexicon")]
        public IActionResult Lexicon() => Content(ArkSupport.LexiconJson(), "application/json; charset=utf-8");

        /// <summary>
        /// Matches an observation against the lexicon, and looks at the named client and at how this
        /// request reached the server.
        /// </summary>
        // CSRF: JSON-only ([Consumes]) and no CORS grant, so a cross-site page cannot send it; it changes nothing.
        [HttpPost("diagnose")]  // nosemgrep: csharp.dotnet.security.mvc-missing-antiforgery.mvc-missing-antiforgery
        [Consumes("application/json")]
        public async Task<IActionResult> Diagnose([FromBody] DiagnoseRequest? request)
        {
            Response.Headers.CacheControl = "no-store";
            request ??= new DiagnoseRequest();
            var text = request.text ?? "";
            if (text.Length > MaxText)
                return BadRequest(new { error = true, code = "too_long", msg = $"paste at most {MaxText} characters: the message, the address and a few log lines are enough." });

            var report = ArkSupport.Diagnose(text, request.status, request.library);
            var client = await FindClientAsync(request.tenant_id, request.client_id);
            if (!string.IsNullOrWhiteSpace(request.client_id) && client == null)
                return NotFound(new { error = true, code = "unknown_client", msg = $"there is no client '{request.client_id}' in tenant '{request.tenant_id}'." });

            return new JsonResult(new
            {
                error = false,
                code = report.Matches.Count > 0 ? "matched" : "no_match",
                msg = report.Matches.Count > 0
                    ? $"{report.Matches.Count} known issue(s) fit what you pasted."
                    : "Nothing known fits what you pasted. Add the message word for word, the address in the address bar and the HTTP status.",
                data = new
                {
                    report,
                    text = ArkSupport.Format(report, request.library),
                    client = client == null ? null : new { client_id = client.client_id, tenant_id = client.tenant_id, findings = (await CheckClientAsync(client)).Select(ArkIdpSupport.View) },
                    server = new { findings = ArkIdpSupport.CheckServer(HttpContext, BaseUrl, Db.Database.ProviderName).Select(ArkIdpSupport.View) }
                }
            }, ArkSupport.Json);
        }

        /// <summary>What the server can see about one client's registration, and about itself.</summary>
        [HttpGet("check")]
        public async Task<IActionResult> Check([FromQuery] string? tenant_id, [FromQuery] string? client_id)
        {
            Response.Headers.CacheControl = "no-store";
            var client = await FindClientAsync(tenant_id, client_id);
            if (!string.IsNullOrWhiteSpace(client_id) && client == null)
                return NotFound(new { error = true, code = "unknown_client", msg = $"there is no client '{client_id}' in tenant '{tenant_id}'." });
            return Ok(new
            {
                error = false, code = "checked", msg = "what this server can see for itself.",
                data = new
                {
                    client = client == null ? null : new { client_id = client.client_id, tenant_id = client.tenant_id, findings = (await CheckClientAsync(client)).Select(ArkIdpSupport.View) },
                    server = new { findings = ArkIdpSupport.CheckServer(HttpContext, BaseUrl, Db.Database.ProviderName).Select(ArkIdpSupport.View) }
                }
            });
        }

        private async Task<ArkClient?> FindClientAsync(string? tenantId, string? clientId)
        {
            if (string.IsNullOrWhiteSpace(tenantId) || string.IsNullOrWhiteSpace(clientId)) return null;
            return await Protocol.ArkLookup.ClientAsync(Db, tenantId.Trim(), clientId.Trim());
        }

        private async Task<List<ArkIdpSupport.Finding>> CheckClientAsync(ArkClient client)
        {
            var people = await Db.user_client_claims.CountAsync(m => m.client_id == client.id);
            var siblings = await Db.clients.AsNoTracking().Where(c => c.tenant_id == client.tenant_id).ToListAsync();
            Uri.TryCreate(BaseUrl, UriKind.Absolute, out var configured);
            var server = Protocol.ArkConfigSnapshot.Server(HttpContext.RequestServices.GetRequiredService<IConfiguration>());
            return ArkIdpSupport.CheckClient(client, people, siblings, configured?.Host ?? Request.Host.Host, server?.Oidc?.DefaultResponseMode);
        }
    }
}
