// Checks of the support lexicon and its .NET matcher. `dotnet run` from this folder; exit code 0 = all passed.
using System.Text.Json;
using Ark.oAuth.Support;

var root = FindRoot();
var failures = new List<string>();
void Check(bool ok, string what) { if (!ok) failures.Add(what); }

// ---- the lexicon itself ---------------------------------------------------------------------
var areas = new[] { "sign-in", "sign-out", "tokens", "registration", "hosting", "server-setup", "database", "scale", "agents", "mcp", "webhooks", "packages", "audit" };
var libraries = new[] { "*", "server", "dotnet", "python", "node", "browser", "rust" };
var ids = new HashSet<string>(StringComparer.Ordinal);
foreach (var s in ArkSupport.Skills)
{
    var at = $"skill '{s.Id}'";
    Check(System.Text.RegularExpressions.Regex.IsMatch(s.Id, "^[a-z0-9]+(-[a-z0-9]+)*$"), $"{at}: id is not kebab-case");
    Check(ids.Add(s.Id), $"{at}: id used twice");
    Check(s.Title.Length is > 0 and <= 120, $"{at}: title missing or over 120 characters");
    Check(areas.Contains(s.Area), $"{at}: unknown area '{s.Area}'");
    Check(s.Libraries.Count > 0 && s.Libraries.All(libraries.Contains), $"{at}: libraries empty or unknown");
    Check(s.Side is "client" or "server" or "hosting", $"{at}: side '{s.Side}'");
    Check(s.Severity is "blocker" or "degraded" or "notice", $"{at}: severity '{s.Severity}'");
    Check(s.LooksLike.Length > 0 && s.Cause.Length > 0, $"{at}: looks_like and cause are required");
    Check(s.Symptoms.Count > 0 && s.Confirm.Count > 0 && s.Fix.Count > 0, $"{at}: symptoms, confirm and fix each need an entry");
    Check(s.Signals.Count > 0, $"{at}: no signal");
    foreach (var g in s.Signals)
    {
        Check(g.All is { Count: > 0 } || g.Any is { Count: > 0 } || g.Status != null, $"{at}: a signal with neither all, any nor status never matches");
        foreach (var term in (g.All ?? new()).Concat(g.Any ?? new()).Concat(g.None ?? new()))
            Check(term.Length >= 2 && term == term.ToLowerInvariant() && term.All(char.IsAscii), $"{at}: signal term '{term}' must be lower case, ASCII and at least two characters");
        Check(g.Weight is null or (>= 1 and <= 10), $"{at}: weight out of range");
    }
    foreach (var f in s.Fix)
    {
        Check(f.Who is "developer" or "operator" or "hosting", $"{at}: fix.who '{f.Who}'");
        Check(f.Settings == null || f.Settings.Keys.All(k => k != "*" && libraries.Contains(k)), $"{at}: fix.settings names an unknown library");
    }
    foreach (var doc in s.Docs)
        Check(File.Exists(Path.Combine(root, doc)), $"{at}: docs names '{doc}', which is not in the repository");
}

// ---- the cases every implementation passes ----------------------------------------------------
using var cases = JsonDocument.Parse(File.ReadAllText(Path.Combine(root, "agents/agent-002-support/lexicon/cases.json")));
var covered = new HashSet<string>(StringComparer.Ordinal);
var count = 0;
foreach (var c in cases.RootElement.GetProperty("cases").EnumerateArray())
{
    count++;
    var name = c.GetProperty("name").GetString();
    var expect = c.GetProperty("expect").ValueKind == JsonValueKind.Null ? null : c.GetProperty("expect").GetString();
    int? status = c.TryGetProperty("status", out var st) ? st.GetInt32() : null;
    var library = c.TryGetProperty("library", out var lib) ? lib.GetString() : null;
    var report = ArkSupport.Diagnose(c.GetProperty("text").GetString(), status, library);
    var got = report.Matches.FirstOrDefault()?.Id;
    if (expect != null) { covered.Add(expect); Check(ids.Contains(expect), $"case '{name}': expects '{expect}', which is not a skill"); }
    Check(got == expect, $"case '{name}': expected {expect ?? "no match"}, got {got ?? "no match"}"
        + (report.Matches.Count > 1 ? $" (then {string.Join(", ", report.Matches.Skip(1).Select(m => $"{m.Id}:{m.Score}"))})" : ""));
}
foreach (var id in ids.Where(id => !covered.Contains(id)))
    failures.Add($"skill '{id}': no case in cases.json expects it");

// ---- the skills that code names ----------------------------------------------------------------
// The server's own findings and the libraries' probes point at skills by id. An id that is not in
// the lexicon would send somebody to an explanation that does not exist.
foreach (var (file, pattern) in new[]
{
    ("Ark.oAuth.Oidc/Ark.oAuth.Oidc/Support/ArkIdpSupport.cs", @"(?:Known\(|\] = )""([a-z0-9]+(?:-[a-z0-9]+)+)"""),
    ("Ark.oAuth.Oidc/Ark.oAuth.Client/Diagnostics/ArkSupportClient.cs", @"SkillId = ""([a-z0-9]+(?:-[a-z0-9]+)+)"""),
    ("ark_oauth_client_py/src/ark_oauth_client/support/callback_probe.py", @"SKILL_ID = ""([a-z0-9]+(?:-[a-z0-9]+)+)"""),
})
{
    var path = Path.Combine(root, file);
    if (!File.Exists(path)) { failures.Add($"'{file}' is not where the checks expect it"); continue; }
    var named = System.Text.RegularExpressions.Regex.Matches(File.ReadAllText(path), pattern).Select(m => m.Groups[1].Value).Distinct().ToList();
    Check(named.Count > 0, $"'{file}': no skill id found, so the pattern in these checks no longer fits the file");
    foreach (var id in named) Check(ids.Contains(id), $"'{file}' names skill '{id}', which is not in the lexicon");
}

// ---- the report as JSON and as text -----------------------------------------------------------
var sample = ArkSupport.Diagnose("/signin-oidc?code=a&state=b&iss=https%3A%2F%2Fidp.example.com%2Ft 403 - Forbidden: Access is denied.", library: "dotnet");
var json = JsonSerializer.Serialize(sample, ArkSupport.Json);
Check(json.Contains("\"lexicon_version\"") && json.Contains("\"looks_like\"") && json.Contains("\"matches\""), "the report's JSON is not snake_case");
var text = ArkSupport.Format(sample, "dotnet");
Check(text.StartsWith("1. ") && text.Contains("Looks like:") && text.Contains("Fix (") && text.Contains("dotnet:") && !text.Contains("python:"), "the text form misses a part, or shows another library's setting");
Check(ArkSupport.Format(ArkSupport.Diagnose("nothing to see")).StartsWith("No known issue matched"), "an empty report must say so");

Console.WriteLine($"lexicon v{ArkSupport.LexiconVersion} ({ArkSupport.LexiconUpdated}): {ArkSupport.Skills.Count} skills, {count} cases");
if (failures.Count == 0) { Console.WriteLine("all checks passed"); return 0; }
foreach (var f in failures) Console.WriteLine("FAILED  " + f);
Console.WriteLine($"{failures.Count} failed");
return 1;

static string FindRoot()
{
    for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        if (Directory.Exists(Path.Combine(dir.FullName, "agents", "agent-002-support", "lexicon"))) return dir.FullName;
    throw new InvalidOperationException("run from inside the repository: agents/agent-002-support/lexicon was not found above " + AppContext.BaseDirectory);
}
