// Ark Support: the lexicon of known issues and the matcher over it.
//
// This one file is compiled into both Ark.oAuth.Oidc (the identity server) and Ark.oAuth.Client,
// with the lexicon beside it as an embedded resource. It is linked, not referenced as an assembly,
// because an application may hold both packages and two packages cannot ship the same DLL. The
// namespace differs per package for the same reason: the types are public in each.
//
// The rules are in ../MATCHING.md and the cases every implementation passes in ../lexicon/cases.json.
// Nothing here reads configuration, the network or the clock.

using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

#nullable enable

#if ARK_SUPPORT_SERVER
namespace Ark.oAuth.Oidc.Support
#else
namespace Ark.oAuth.Support
#endif
{
    /// <summary>One known issue: how to recognise it, confirm it and fix it.</summary>
    public sealed class ArkSupportSkill
    {
        public string Id { get; set; } = "";
        public string Title { get; set; } = "";
        public string Area { get; set; } = "";
        public List<string> Libraries { get; set; } = new();
        /// <summary>Where the fix is made: client, server or hosting.</summary>
        public string Side { get; set; } = "";
        public string Severity { get; set; } = "";
        /// <summary>What it is usually taken for.</summary>
        public string LooksLike { get; set; } = "";
        public List<string> Symptoms { get; set; } = new();
        public List<ArkSupportSignal> Signals { get; set; } = new();
        public string Cause { get; set; } = "";
        public List<ArkSupportStep> Confirm { get; set; } = new();
        /// <summary>The automated check that settles it, where one exists.</summary>
        public string? Probe { get; set; }
        public List<ArkSupportFix> Fix { get; set; } = new();
        public List<string> Avoid { get; set; } = new();
        public List<string> Standards { get; set; } = new();
        public List<string> Docs { get; set; } = new();
        public string? Since { get; set; }
        public string? FixedIn { get; set; }
    }

    public sealed class ArkSupportSignal
    {
        public List<string>? All { get; set; }
        public List<string>? Any { get; set; }
        public List<string>? None { get; set; }
        public int? Status { get; set; }
        public int? Weight { get; set; }
    }

    public sealed class ArkSupportStep
    {
        public string Do { get; set; } = "";
        public string? Run { get; set; }
        public string? Expect { get; set; }
    }

    public sealed class ArkSupportFix
    {
        /// <summary>developer (of the application), operator (of the identity server) or hosting.</summary>
        public string Who { get; set; } = "";
        public string Do { get; set; } = "";
        /// <summary>The setting or call, per library.</summary>
        public Dictionary<string, string>? Settings { get; set; }
    }

    /// <summary>A skill that matched an observation.</summary>
    public sealed class ArkSupportMatch
    {
        public string Id { get; set; } = "";
        public string Title { get; set; } = "";
        /// <summary>high, medium or low.</summary>
        public string Confidence { get; set; } = "";
        public int Score { get; set; }
        public string Area { get; set; } = "";
        public string Side { get; set; } = "";
        public string Severity { get; set; } = "";
        public string LooksLike { get; set; } = "";
        public string Cause { get; set; } = "";
        public List<ArkSupportStep> Confirm { get; set; } = new();
        public string? Probe { get; set; }
        public List<ArkSupportFix> Fix { get; set; } = new();
        public List<string> Avoid { get; set; } = new();
        public List<string> Standards { get; set; } = new();
        public List<string> Docs { get; set; } = new();
    }

    public sealed class ArkSupportReport
    {
        public int LexiconVersion { get; set; }
        public List<ArkSupportMatch> Matches { get; set; } = new();
    }

    /// <summary>
    /// The support lexicon and the matcher over it: paste what was seen (an error message, a URL,
    /// a log line) and get the known issues it fits, each with its cause, a way to confirm it and
    /// the fix. Deterministic: no model, no network.
    /// </summary>
    public static class ArkSupport
    {
        private sealed class LexiconFile
        {
            public int Version { get; set; }
            public string Updated { get; set; } = "";
            public List<ArkSupportSkill> Skills { get; set; } = new();
        }

        /// <summary>The JSON of everything this type returns: snake_case, as the lexicon itself.</summary>
        public static readonly JsonSerializerOptions Json = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            WriteIndented = true
        };

        private static readonly Lazy<LexiconFile> Loaded = new(() =>
        {
            using var stream = typeof(ArkSupport).Assembly.GetManifestResourceStream("ark-support-lexicon.json")
                ?? throw new InvalidOperationException("the support lexicon is not embedded in this assembly.");
            return JsonSerializer.Deserialize<LexiconFile>(stream, Json)
                ?? throw new InvalidOperationException("the support lexicon is empty.");
        });

        /// <summary>The lexicon as shipped, for a caller that wants the file itself.</summary>
        public static string LexiconJson()
        {
            using var stream = typeof(ArkSupport).Assembly.GetManifestResourceStream("ark-support-lexicon.json")!;
            using var reader = new StreamReader(stream, Encoding.UTF8);
            return reader.ReadToEnd();
        }

        public static int LexiconVersion => Loaded.Value.Version;
        /// <summary>The day the lexicon was last added to.</summary>
        public static string LexiconUpdated => Loaded.Value.Updated;
        public static IReadOnlyList<ArkSupportSkill> Skills => Loaded.Value.Skills;

        public static ArkSupportSkill? Skill(string id) =>
            Skills.FirstOrDefault(s => string.Equals(s.Id, id, StringComparison.Ordinal));

        /// <summary>
        /// Matches what was observed against the lexicon.
        /// </summary>
        /// <param name="text">An error message, a URL, a log line, a response body: anything seen.</param>
        /// <param name="status">The HTTP status, when known.</param>
        /// <param name="library">server, dotnet, python, node, browser or rust: where it was seen.</param>
        /// <param name="max">How many matches to return at most.</param>
        public static ArkSupportReport Diagnose(string? text, int? status = null, string? library = null, int max = 5) =>
            Diagnose(Skills, Loaded.Value.Version, text, status, library, max);

        internal static ArkSupportReport Diagnose(
            IReadOnlyList<ArkSupportSkill> skills, int version, string? text, int? status, string? library, int max)
        {
            var hay = Haystack(text ?? "");
            library = string.IsNullOrWhiteSpace(library) ? null : library.Trim().ToLowerInvariant();

            var found = new List<(int score, ArkSupportSkill skill)>();
            foreach (var skill in skills)
            {
                if (library != null && !skill.Libraries.Contains("*") && !skill.Libraries.Contains(library)) continue;

                int best = 0, count = 0;
                foreach (var signal in skill.Signals)
                {
                    if (!Matches(signal, hay, status)) continue;
                    count++;
                    best = Math.Max(best, signal.Weight ?? 5);
                }
                if (count > 0) found.Add((best + Math.Min(3, count - 1), skill));
            }

            return new ArkSupportReport
            {
                LexiconVersion = version,
                Matches = found
                    .OrderByDescending(f => f.score).ThenBy(f => f.skill.Id, StringComparer.Ordinal)
                    .Take(Math.Max(0, max))
                    .Select(f => new ArkSupportMatch
                    {
                        Id = f.skill.Id, Title = f.skill.Title,
                        Confidence = f.score >= 8 ? "high" : f.score >= 5 ? "medium" : "low",
                        Score = f.score, Area = f.skill.Area, Side = f.skill.Side, Severity = f.skill.Severity,
                        LooksLike = f.skill.LooksLike, Cause = f.skill.Cause, Confirm = f.skill.Confirm,
                        Probe = f.skill.Probe, Fix = f.skill.Fix, Avoid = f.skill.Avoid,
                        Standards = f.skill.Standards, Docs = f.skill.Docs
                    }).ToList()
            };
        }

        private static bool Matches(ArkSupportSignal signal, string hay, int? status)
        {
            var hasAll = signal.All is { Count: > 0 };
            var hasAny = signal.Any is { Count: > 0 };
            if (!hasAll && !hasAny && signal.Status == null) return false;

            if (hasAll && !signal.All!.All(term => Occurs(hay, term))) return false;
            if (hasAny && !signal.Any!.Any(term => Occurs(hay, term))) return false;
            if (signal.None is { Count: > 0 } && signal.None.Any(term => Occurs(hay, term))) return false;
            if (signal.Status is { } wanted)
            {
                if (status != null) { if (status != wanted) return false; }
                else if (!StandaloneNumber(hay, wanted.ToString(System.Globalization.CultureInfo.InvariantCulture))) return false;
            }
            return true;
        }

        private static bool Occurs(string hay, string term) =>
            hay.Contains(term.ToLowerInvariant(), StringComparison.Ordinal);

        private static bool StandaloneNumber(string hay, string digits)
        {
            for (var at = hay.IndexOf(digits, StringComparison.Ordinal); at >= 0;
                 at = hay.IndexOf(digits, at + 1, StringComparison.Ordinal))
            {
                var before = at > 0 && char.IsAsciiDigit(hay[at - 1]);
                var end = at + digits.Length;
                var after = end < hay.Length && char.IsAsciiDigit(hay[end]);
                if (!before && !after) return true;
            }
            return false;
        }

        /// <summary>The text, a newline, the text with ASCII percent-escapes decoded; lower-cased.</summary>
        internal static string Haystack(string text)
        {
            var decoded = new StringBuilder(text.Length);
            for (var i = 0; i < text.Length; i++)
            {
                if (text[i] == '%' && i + 2 < text.Length
                    && Uri.IsHexDigit(text[i + 1]) && Uri.IsHexDigit(text[i + 2]))
                {
                    var value = Convert.ToInt32(text.Substring(i + 1, 2), 16);
                    if (value < 0x80) { decoded.Append((char)value); i += 2; continue; }
                }
                decoded.Append(text[i]);
            }
            return (text + "\n" + decoded).ToLowerInvariant();
        }

        /// <summary>
        /// A report as text for a person. With a library named, each fix shows that library's
        /// setting; otherwise every library's.
        /// </summary>
        public static string Format(ArkSupportReport report, string? library = null)
        {
            if (report.Matches.Count == 0)
                return "No known issue matched. Add what the page or the log said word for word, the address in the address bar and the HTTP status; ArkSupport.Skills lists everything that is known.";

            library = string.IsNullOrWhiteSpace(library) ? null : library.Trim().ToLowerInvariant();
            var text = new StringBuilder();
            var number = 0;
            foreach (var m in report.Matches)
            {
                if (number++ > 0) text.AppendLine();
                text.AppendLine($"{number}. {m.Title} [{m.Confidence}] ({m.Id})");
                text.AppendLine($"   Looks like: {m.LooksLike}");
                text.AppendLine($"   Cause: {m.Cause}");
                foreach (var step in m.Confirm)
                    text.AppendLine($"   Confirm: {step.Do}"
                        + (string.IsNullOrEmpty(step.Run) ? "" : $" Run: {step.Run}")
                        + (string.IsNullOrEmpty(step.Expect) ? "" : $" Expect: {step.Expect}"));
                foreach (var fix in m.Fix)
                {
                    text.AppendLine($"   Fix ({fix.Who}): {fix.Do}");
                    if (fix.Settings == null) continue;
                    foreach (var (name, value) in fix.Settings.OrderBy(s => s.Key, StringComparer.Ordinal))
                        if (library == null || name == library || name == "server")
                            text.AppendLine($"      {name}: {value}");
                }
                foreach (var avoid in m.Avoid) text.AppendLine($"   Avoid: {avoid}");
                if (m.Docs.Count > 0) text.AppendLine($"   Docs: {string.Join(", ", m.Docs)}");
            }
            return text.ToString().TrimEnd();
        }
    }
}
