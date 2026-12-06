using System.Reflection;
using Ark.oAuth.Support;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Ark.oAuth
{
    /// <summary>
    /// What <see cref="ArkSupportProbes.ProbeCallbackAsync"/> found. The same shape, under the
    /// same names, as the Python and Node clients' <c>probe_callback</c> / <c>probeCallback</c>.
    /// </summary>
    public sealed class ArkCallbackProbe
    {
        /// <summary>The probe's name in the support lexicon: <c>callback-query-url</c>.</summary>
        public string Probe { get; set; } = ArkSupportProbes.CallbackProbeId;
        /// <summary>
        /// True when the callback address is refused because <c>iss</c> is a link, false when it
        /// is not refused, null when the two answers do not settle it or a request failed.
        /// </summary>
        public bool? Blocked { get; set; }
        /// <summary>The status with <c>iss</c> as the link it really is.</summary>
        public int? WithLink { get; set; }
        /// <summary>The status with the same value less its scheme.</summary>
        public int? WithoutLink { get; set; }
        /// <summary>The skill that explains it, when <see cref="Blocked"/> is true.</summary>
        public string? Skill { get; set; }
        public string Note { get; set; } = "";
    }

    /// <summary>
    /// The automated checks the support lexicon names. Each settles one skill without anybody
    /// signing in.
    /// </summary>
    public static class ArkSupportProbes
    {
        public const string CallbackProbeId = "callback-query-url";
        public const string CallbackSkillId = "callback-403-firewall-iss";

        /// <summary>
        /// Tells whether something in front of <paramref name="redirectUri"/> refuses a sign-in
        /// callback because <c>iss</c> is a link to another host.
        ///
        /// Every answer to a sign-in carries <c>iss</c>, the provider's own address (RFC 9207). A
        /// web application firewall may take a query-string value that links to another host for
        /// an attack and answer the callback with its own 403 before the application runs, which
        /// then logs nothing. This asks the callback address twice, once with <c>iss</c> as the
        /// link it really is and once with the same value less its scheme, and compares the two
        /// answers. Both are GETs with no code and no state: nothing is signed in or changed.
        /// </summary>
        /// <param name="redirectUri">The registered callback, e.g. https://app.example.com/signin-oidc.</param>
        /// <param name="issuer">The provider's issuer (the Authority).</param>
        /// <param name="send">Replaces the HTTP call, for a test or a host reached through a proxy.</param>
        /// <exception cref="ArgumentException">An address that is not http or https.</exception>
        public static async Task<ArkCallbackProbe> ProbeCallbackAsync(
            string redirectUri, string issuer,
            Func<string, CancellationToken, Task<int>>? send = null,
            CancellationToken cancellationToken = default)
        {
            var target = HttpUrl(redirectUri, nameof(redirectUri));
            var link = HttpUrl(issuer, nameof(issuer));
            var bare = link[(link.IndexOf("://", StringComparison.Ordinal) + 3)..];

            var joiner = target.Contains('?') ? "&" : "?";
            var withLinkUrl = $"{target}{joiner}ark_probe=1&iss={Uri.EscapeDataString(link)}";
            var withoutLinkUrl = $"{target}{joiner}ark_probe=1&iss={Uri.EscapeDataString(bare)}";

            HttpClient? own = null;
            if (send == null)
            {
                // Its own client: a redirect is the application's answer, and the answer is what
                // is being asked for, so it must not be followed.
                own = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(10) };
                var version = typeof(ArkSupportProbes).Assembly.GetName().Version?.ToString(3) ?? "0";
                own.DefaultRequestHeaders.UserAgent.ParseAdd($"ark-doctor/{version}");
                send = async (url, ct) =>
                {
                    using var response = await own.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
                    return (int)response.StatusCode;
                };
            }

            var result = new ArkCallbackProbe();
            string? failed = null, reason = null;
            try
            {
                try { result.WithLink = await send(withLinkUrl, cancellationToken); }
                catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
                { failed = "with the link"; reason = ex.Message; }

                if (failed == null)
                {
                    try { result.WithoutLink = await send(withoutLinkUrl, cancellationToken); }
                    catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
                    { failed = "without the link"; reason = ex.Message; }
                }
            }
            finally { own?.Dispose(); }

            if (failed != null)
            {
                result.Note = $"The request {failed} got no answer ({reason}), so nothing can be said. " +
                              "Check the address and that this machine can reach it.";
            }
            else if (result.WithLink is not (403 or 406))
            {
                result.Blocked = false;
                result.Note = $"The callback address answered {result.WithLink} with iss as a link, so nothing in front of " +
                              "the application refuses it from here. A firewall may still treat another network differently.";
            }
            else if (result.WithoutLink != result.WithLink)
            {
                result.Blocked = true;
                result.Skill = CallbackSkillId;
                result.Note = $"The callback address answers {result.WithLink} when iss is a link and {result.WithoutLink} when " +
                              "it is not: something in front of the application reads iss as a link to another host " +
                              $"and refuses it. ArkSupport.Skill(\"{CallbackSkillId}\") has the cause and the fix.";
            }
            else
            {
                result.Note = $"The callback address answers {result.WithLink} with and without a link in iss, so the link " +
                              "is not what is refused here. Something refuses the address itself.";
            }
            return result;
        }

        /// <summary>Only http and https: this checks a web address, and is never a way to read anything else.</summary>
        private static string HttpUrl(string value, string name)
        {
            var text = (value ?? "").Trim();
            if (!Uri.TryCreate(text, UriKind.Absolute, out var uri)
                || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps) || string.IsNullOrEmpty(uri.Host))
                throw new ArgumentException($"{name} must be an http or https URL, but is '{value}'.", name);
            return text;
        }
    }

    /// <summary>
    /// The hint this library adds where it already reports a failure.
    ///
    /// A failed sign-in is reported as it always was: the same redirect, the same
    /// <c>auth_error</c>. Beside it, when the lexicon knows the failure for certain, one line goes
    /// to the log naming the skill. Only a <c>high</c> match is mentioned: a hint that is
    /// sometimes wrong sends somebody the wrong way at the moment they are least able to tell.
    /// </summary>
    public static class ArkSupportHints
    {
        /// <summary>This library's name in the lexicon.</summary>
        public const string Library = "dotnet";

        /// <summary>
        /// The confident match for a failure's text, or null. Never throws: a hint that cannot be
        /// worked out is no reason for a sign-in to fail differently.
        /// </summary>
        public static ArkSupportMatch? For(string? text, int? status = null)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(text)) return null;
                var match = ArkSupport.Diagnose(text, status, Library, max: 1).Matches.FirstOrDefault();
                return match is { Confidence: "high" } ? match : null;
            }
            catch { return null; }
        }

        /// <summary>Logs the one line for a failure the lexicon knows, and returns the match.</summary>
        internal static ArkSupportMatch? Note(HttpContext? context, string? text, int? status = null)
        {
            var match = For(text, status);
            if (match == null) return null;
            try
            {
                context?.RequestServices.GetService<ILoggerFactory>()?.CreateLogger("Ark.oAuth.Client")
                    .LogWarning("ark-support: {SkillId}: {Title}. ArkSupport.Skill(\"{SkillRef}\") has the cause and the fix.",
                        match.Id, match.Title, match.Id);
            }
            catch { /* the hint must never be the failure */ }
            return match;
        }
    }
}
