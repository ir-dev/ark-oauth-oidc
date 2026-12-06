using System.Data.Common;
using System.Security.Cryptography;
using Ark.oAuth;
using Ark.oAuth.Oidc;
using Ark.oAuth.Oidc.Protocol;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Configuration;

// Real SQLite writes through separate contexts, with both requests held after reading the
// same reset link. No server, existing database or fixed credential is used by these checks.
var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
{
    ["ark_oauth_server:TenantId"] = "security-check",
    ["ark_oauth_server:PasswordLinkLifetimeHours"] = "72"
}).Build();
var util = new ArkUtil(config);
var directory = Path.Combine(Path.GetTempPath(), $"ark-security-{Guid.NewGuid():N}");
Directory.CreateDirectory(directory);
var connection = $"Data Source={Path.Combine(directory, "checks.db")};Pooling=False";

ArkDataContext Context(ResetReadGate? gate = null)
{
    var options = new DbContextOptionsBuilder<ArkDataContext>().UseSqlite(connection);
    if (gate != null) options.AddInterceptors(gate);
    return new ArkDataContext(options.Options, config);
}

void Check(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}

async Task<(string Subject, string Reference)> SeedAsync(DateTime? issued = null)
{
    await using var db = Context();
    var subject = $"{Guid.NewGuid():N}@example.invalid";
    var reference = Guid.NewGuid().ToString();
    db.users.Add(new ArkUser
    {
        id = Guid.NewGuid().ToString(), email = subject, name = "Security check",
        ref_uid = reference, reset_mode = true,
        hash_pw = util.HashPasswordPBKDF2(Convert.ToHexString(RandomNumberGenerator.GetBytes(24))),
        at = (issued ?? DateTime.UtcNow).ToString("yyyy-MM-ddTHH:mm:ss")
    });
    await db.SaveChangesAsync();
    return (subject, reference);
}

async Task<bool> RedeemAsync(string reference, string password, ResetReadGate? gate = null)
{
    await using var db = Context(gate);
    try { return await new DataAccess(db, util).UpdatePassword(reference, password); }
    catch (ApplicationException) { return false; }
}

try
{
    await using (var db = Context()) await db.Database.EnsureCreatedAsync();

    var (subject, reference) = await SeedAsync();
    var firstPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
    var secondPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
    await using (var db = Context())
    {
        db.sessions.Add(new ArkSession
        {
            session_id = Guid.NewGuid().ToString(), tenant_id = "security-check", subject = subject,
            expires_at = DateTime.UtcNow.AddHours(1)
        });
        db.refresh_tokens.Add(new ArkRefreshToken
        {
            token_hash = Guid.NewGuid().ToString(), family_id = Guid.NewGuid().ToString(),
            tenant_id = "security-check", client_id = "client", subject = subject,
            expires_at = DateTime.UtcNow.AddHours(1)
        });
        await db.SaveChangesAsync();
    }
    var race = new ResetReadGate(2);
    var first = RedeemAsync(reference, firstPassword, race);
    var second = RedeemAsync(reference, secondPassword, race);
    await race.AllRead.Task.WaitAsync(TimeSpan.FromSeconds(10));
    race.Release.TrySetResult();
    var results = await Task.WhenAll(first, second);
    Check(results.Count(ok => ok) == 1, "Concurrent requests both redeemed a single-use reset link.");
    await using (var db = Context())
    {
        var user = await db.users.SingleAsync(u => u.email == subject);
        Check(ArkCrypto.VerifySecret(results[0] ? firstPassword : secondPassword, user.hash_pw),
            "The losing request overwrote the winning password.");
        Check(user.reset_mode == false && user.ref_uid != reference, "The reset link was not spent.");
        Check(await db.sessions.Where(s => s.subject == subject).AllAsync(s => s.revoked),
            "Password reset left an existing session open.");
        Check(await db.refresh_tokens.Where(t => t.subject == subject).AllAsync(t => t.revoked),
            "Password reset left an existing refresh token valid.");
    }
    Check(!await RedeemAsync(reference, secondPassword), "A spent reset link was accepted again.");
    Console.WriteLine("PASS: concurrent reset and subsequent replay accept exactly one password");

    // Reissuing or cancelling the reset between its read and its write invalidates the old request.
    foreach (var cancel in new[] { false, true })
    {
        var (login, oldReference) = await SeedAsync();
        var gate = new ResetReadGate(1);
        var pending = RedeemAsync(oldReference, firstPassword, gate);
        await gate.AllRead.Task.WaitAsync(TimeSpan.FromSeconds(10));
        var replacement = Guid.NewGuid().ToString();
        await using (var db = Context())
            await db.users.Where(u => u.email == login).ExecuteUpdateAsync(s => s
                .SetProperty(u => u.ref_uid, cancel ? oldReference : replacement)
                .SetProperty(u => u.reset_mode, !cancel)
                .SetProperty(u => u.name, "Changed during reset"));
        gate.Release.TrySetResult();
        Check(!await pending, "An in-flight request redeemed a reissued or cancelled reset link.");
        await using (var db = Context())
        {
            var user = await db.users.SingleAsync(u => u.email == login);
            Check(user.name == "Changed during reset", "Reset overwrote a concurrent account edit.");
            Check(!ArkCrypto.VerifySecret(firstPassword, user.hash_pw), "Invalidated reset changed the password.");
        }
        if (!cancel) Check(await RedeemAsync(replacement, secondPassword), "The replacement reset link failed.");
    }
    Console.WriteLine("PASS: reissued and cancelled reset links reject in-flight requests");

    var (_, expired) = await SeedAsync(DateTime.UtcNow.AddHours(-73));
    Check(!await RedeemAsync(expired, firstPassword), "An expired reset link was accepted.");
    Check(!await RedeemAsync(Guid.NewGuid().ToString(), firstPassword), "An unknown reset link was accepted.");
    Console.WriteLine("PASS: expired and unknown reset links are refused");
}
finally
{
    Directory.Delete(directory, recursive: true);
}

sealed class ResetReadGate(int readers) : DbCommandInterceptor
{
    int remaining = readers;
    public TaskCompletionSource AllRead { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public override async ValueTask<InterceptionResult> DataReaderClosingAsync(
        DbCommand command, DataReaderClosingEventData eventData, InterceptionResult result)
    {
        if (command.CommandText.StartsWith("SELECT", StringComparison.Ordinal)
            && command.CommandText.Contains("WHERE", StringComparison.Ordinal)
            && command.CommandText.Contains(".\"ref_uid\" =", StringComparison.Ordinal))
        {
            // The row is materialized. Close its reader before waiting so SQLite's read lock
            // cannot obstruct the competing write or the administrator's edit.
            await eventData.DataReader.CloseAsync();
            if (Interlocked.Decrement(ref remaining) == 0) AllRead.TrySetResult();
            await Release.Task.WaitAsync(TimeSpan.FromSeconds(10));
        }
        return result;
    }
}
