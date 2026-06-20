using Auth0Example.Models;
using Auth0Example.Services;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllersWithViews();
builder.Services.AddScoped<IAccountCookieService, AccountCookieService>();

// Persist Data Protection keys so encrypted cookies survive app restarts and hot-reloads.
builder.Services.AddDataProtection()
    .PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(builder.Environment.ContentRootPath, ".data-protection-keys")))
    .SetApplicationName("Auth0Example");

builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    options.DefaultSignInScheme       = CookieAuthenticationDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme    = OpenIdConnectDefaults.AuthenticationScheme;
})
.AddCookie()
.AddOpenIdConnect(options =>
{
    var auth0 = builder.Configuration.GetSection("Auth0");

    options.Authority    = $"https://{auth0["Domain"]}";
    options.ClientId     = auth0["ClientId"];
    options.ClientSecret = auth0["ClientSecret"];
    options.ResponseType = OpenIdConnectResponseType.Code;

    options.Scope.Clear();
    options.Scope.Add("openid");
    options.Scope.Add("profile");
    options.Scope.Add("email");

    options.CallbackPath  = "/callback";
    options.ClaimsIssuer  = "Auth0";
    options.SaveTokens    = true;

    // GET redirect (query) keeps SameSite=Lax working for the sidecar cookies
    // on the cross-origin Auth0 callback.
    options.ResponseMode = OpenIdConnectResponseMode.Query;

    // Preserve JWT claim names as-is (sub, name, email …) instead of mapping
    // them to long WS-Federation URIs.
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
            context.Response.Redirect(error.Contains("access_denied") ? "/Account/AccessDenied" : "/Home/Error");
            return Task.CompletedTask;
        },

        OnRedirectToIdentityProvider = context =>
        {
            if (context.Properties.Items.ContainsKey("add_account"))
                context.ProtocolMessage.Prompt = "login";
            return Task.CompletedTask;
        },

        OnTokenValidated = context =>
        {
            if (context.Principal is null) return Task.CompletedTask;

            var cookies = context.HttpContext.RequestServices.GetRequiredService<IAccountCookieService>();

            var sub      = context.Principal.FindFirst("sub")?.Value ?? "";
            var name     = context.Principal.FindFirst("name")?.Value ?? "";
            var email    = context.Principal.FindFirst("email")?.Value ?? "";
            var imageUrl = context.Principal.FindFirst("picture")?.Value;
            var idToken  = context.TokenEndpointResponse?.IdToken ?? "";
            var atToken  = context.TokenEndpointResponse?.AccessToken ?? "";

            // Look up the existing PersonId for this sub, or assign a new one.
            var registry   = cookies.GetRegistry(context.HttpContext);
            var existing   = registry.FirstOrDefault(e => e.Sub == sub);
            var personId   = existing?.PersonId ?? Guid.NewGuid().ToString("N");

            // Safety guard: in add-account mode the registry cookie must already be
            // present in Request.Cookies (SameSite=Lax + GET callback ensures it is).
            // If it comes back empty despite being in add-account mode, skip writing —
            // the recovery middleware will merge the new entry on the next same-site
            // request rather than overwriting the existing registry with a single entry.
            bool isAddAccount = context.Properties?.Items.ContainsKey("add_account") == true;
            if (isAddAccount && registry.Count == 0 && existing is null)
            {
                Console.WriteLine("[Cookies] OnTokenValidated — add_account mode but registry not in request; deferring to recovery middleware");
                return Task.CompletedTask;
            }

            var entry = new AccountRegistryEntry
            {
                PersonId  = personId,
                Sub       = sub,
                Name      = name,
                Email     = email,
                ImageUrl  = imageUrl,
                Status    = "active",
                IsCurrent = "yes"   // newly validated login becomes the active account
            };

            cookies.AddOrUpdateRegistry(context.HttpContext, entry);

            var tokens = new AccountTokens { IdToken = idToken, AccessToken = atToken };
            cookies.WriteAccountTokens(context.HttpContext, personId, tokens);
            cookies.WriteAuthToken(context.HttpContext, tokens);

            Console.WriteLine($"[Cookies] OnTokenValidated — wrote 3 cookies for pid={personId}  sub={sub}");
            return Task.CompletedTask;
        },

        OnRedirectToIdentityProviderForSignOut = context =>
        {
            var logoutUri = $"https://{auth0["Domain"]}/v2/logout?client_id={auth0["ClientId"]}";
            var post = context.Properties.RedirectUri;
            if (!string.IsNullOrEmpty(post))
            {
                if (post.StartsWith("/"))
                    post = $"{context.Request.Scheme}://{context.Request.Host}{post}";
                logoutUri += $"&returnTo={Uri.EscapeDataString(post)}";
            }
            context.Response.Redirect(logoutUri);
            context.HandleResponse();
            return Task.CompletedTask;
        }
    };
});

var app = builder.Build();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseRouting();
app.UseAuthentication();

// Recovery middleware: if the authenticated user is missing from the registry
// (e.g. first request after a key rotation reset the cookies), re-add them from
// their current claims. Tokens are not available here, so account-token-{pid} is
// not re-created; the user will need to re-login to restore token cookies.
app.Use(async (context, next) =>
{
    if (context.User.Identity?.IsAuthenticated == true)
    {
        var cookies  = context.RequestServices.GetRequiredService<IAccountCookieService>();
        var activePid = cookies.GetActivePersonId(context);

        if (activePid is null)
        {
            var sub      = context.User.FindFirst("sub")?.Value ?? "";
            var personId = Guid.NewGuid().ToString("N");
            var entry = new AccountRegistryEntry
            {
                PersonId  = personId,
                Sub       = sub,
                Name      = context.User.FindFirst("name")?.Value ?? "",
                Email     = context.User.FindFirst("email")?.Value ?? "",
                ImageUrl  = context.User.FindFirst("picture")?.Value,
                Status    = "active",
                IsCurrent = "yes"   // recovered user is the currently authenticated user
            };
            Console.WriteLine($"[Cookies] Recovery — adding pid={personId}  sub={sub} to registry");
            cookies.AddOrUpdateRegistry(context, entry);
        }
    }
    await next();
});

app.UseAuthorization();
app.MapStaticAssets();
app.MapControllerRoute(name: "default", pattern: "{controller=Home}/{action=Index}/{id?}").WithStaticAssets();

app.Run();
