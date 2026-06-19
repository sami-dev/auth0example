using Auth0Example.Models;
using Auth0Example.Services;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Services.AddControllersWithViews();
builder.Services.AddScoped<IAccountSwitcherService, AccountSwitcherService>();

// Persist Data Protection keys so the sidecar cookie survives app restarts and hot-reloads.
// Without this, in-memory keys are regenerated on every restart, making existing cookies
// unreadable and forcing GetAllAccounts to return [] on every request until re-login.
builder.Services.AddDataProtection()
    .PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(builder.Environment.ContentRootPath, ".data-protection-keys")))
    .SetApplicationName("Auth0Example");

// Configure Auth0 Authentication
builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    options.DefaultSignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = OpenIdConnectDefaults.AuthenticationScheme;
})
.AddCookie()
.AddOpenIdConnect(options =>
{
    var auth0Settings = builder.Configuration.GetSection("Auth0");

    options.Authority = $"https://{auth0Settings["Domain"]}";
    options.ClientId = auth0Settings["ClientId"];
    options.ClientSecret = auth0Settings["ClientSecret"];
    options.ResponseType = OpenIdConnectResponseType.Code;

    options.Scope.Clear();
    options.Scope.Add("openid");
    options.Scope.Add("profile");
    options.Scope.Add("email");

    options.CallbackPath = "/callback";
    options.ClaimsIssuer = "Auth0";
    options.SaveTokens = true;

    // Force the authorization code to be returned as a query-string GET redirect
    // (response_mode=query) instead of the default form_post. This is critical for
    // the account switcher: the sidecar cookie has SameSite=Lax, which browsers
    // only send on cross-origin top-level GET navigations — not on cross-origin
    // POSTs. Without this, the existing account list is invisible during the
    // callback and AddOrUpdateAccount overwrites it with only the new account.
    options.ResponseMode = OpenIdConnectResponseMode.Query;

    // Keep JWT claim names as-is ("sub", "name", "email", …).
    // Without this, the OIDC middleware remaps them to long WS-Federation URIs
    // (e.g. "sub" → ClaimTypes.NameIdentifier), which breaks every lookup that
    // uses the short JWT name — including AccountSwitcherService.
    options.MapInboundClaims = false;

    options.TokenValidationParameters = new Microsoft.IdentityModel.Tokens.TokenValidationParameters
    {
        NameClaimType = "name"
    };

    options.Events = new OpenIdConnectEvents
    {
        OnRemoteFailure = context =>
        {
            context.HandleResponse();

            var error = context.Failure?.Message ?? string.Empty;
            var destination = error.Contains("access_denied")
                ? "/Account/AccessDenied"
                : "/Home/Error";

            context.Response.Redirect(destination);
            return Task.CompletedTask;
        },

        OnRedirectToIdentityProvider = context =>
        {
            // Auth0 supports prompt=login (not select_account) to force the login
            // page even when the user already has an active Auth0 session.
            if (context.Properties.Items.ContainsKey("add_account"))
                context.ProtocolMessage.Prompt = "login";
            return Task.CompletedTask;
        },

        OnTokenValidated = context =>
        {
            if (context.Principal is not null)
            {
                var switcher = context.HttpContext.RequestServices
                    .GetRequiredService<IAccountSwitcherService>();
                var account = AccountInfo.FromClaims(context.Principal.Claims, DateTime.UtcNow);

                // Safety guard: in add-account mode the sidecar cookie must already be in
                // context.Request.Cookies for GetAllAccounts to see it. If it is absent
                // (e.g. browser still has an old SameSite=Strict cookie), do NOT call
                // AddOrUpdateAccount — that would overwrite the existing account list with
                // only the new account. The recovery middleware will merge the new account
                // into the existing cookie on the next same-site request instead.
                bool isAddAccount = context.Properties?.Items.ContainsKey("add_account") == true;
                var existing = switcher.GetAllAccounts(context.HttpContext);

                if (!isAddAccount || existing.Count > 0)
                    switcher.AddOrUpdateAccount(context.HttpContext, account);

                // DEBUG: dump all accounts now stored in the sidecar cookie
                var all = switcher.GetAllAccounts(context.HttpContext);
                Console.WriteLine($"[AccountSwitcher] OnTokenValidated — {all.Count} account(s) in cookie:");
                foreach (var a in all)
                    Console.WriteLine($"  sub={a.UserId}  name={a.Name}  email={a.Email}  addedAt={a.AddedAt:O}");
            }
            return Task.CompletedTask;
        },

        OnRedirectToIdentityProviderForSignOut = context =>
        {
            var logoutUri = $"https://{auth0Settings["Domain"]}/v2/logout?client_id={auth0Settings["ClientId"]}";

            var postLogoutUri = context.Properties.RedirectUri;
            if (!string.IsNullOrEmpty(postLogoutUri))
            {
                if (postLogoutUri.StartsWith("/"))
                {
                    var request = context.Request;
                    postLogoutUri = $"{request.Scheme}://{request.Host}{postLogoutUri}";
                }
                logoutUri += $"&returnTo={Uri.EscapeDataString(postLogoutUri)}";
            }

            context.Response.Redirect(logoutUri);
            context.HandleResponse();

            return Task.CompletedTask;
        }
    };
});

var app = builder.Build();

// Configure the HTTP request pipeline.
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseRouting();

app.UseAuthentication();

// Ensure the active user always has an entry in the sidecar cookie.
// This covers users who logged in before the switcher existed, after a server
// restart that rotated the Data Protection keys, or via a switched session.
app.Use(async (context, next) =>
{
    if (context.User.Identity?.IsAuthenticated == true)
    {
        var switcher = context.RequestServices.GetRequiredService<IAccountSwitcherService>();
        var activeId = context.User.FindFirst("sub")?.Value;
        if (!string.IsNullOrEmpty(activeId) && switcher.GetAccount(context, activeId) is null)
        {
            var account = AccountInfo.FromClaims(context.User.Claims, DateTime.UtcNow);
            switcher.AddOrUpdateAccount(context, account);
        }
    }
    await next();
});

app.UseAuthorization();

app.MapStaticAssets();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}")
    .WithStaticAssets();

app.Run();
