using Ark.oAuth.Oidc;
using Ark.oAuth.Oidc.Webhooks;

// The whole identity provider. Nothing has to be configured first: started with no tenant and no
// database, it serves an Ark.WayMaker at /ark-idp/setup, and once that is finished this same
// process is the IdP — / leads to sign-in, then to the landing page the Ark.WayMaker asked for (the
// admin console unless another page was chosen). No restart.
var builder = WebApplication.CreateBuilder(args);
builder.AddArkIdp();
// Optional: the Webhooks page in the console and the dispatcher behind it. Remove to opt out.
builder.Services.AddArkWebhooks();

var app = builder.Build();

if (!app.Environment.IsDevelopment()) app.UseHsts();
app.UseHttpsRedirection();

app.UseArkIdp();
app.Run();
