# Account Switcher — Implementation Plan

A Google-style multi-account switcher for the Auth0 ASP.NET Core MVC example app. Users can add accounts without signing out, switch between them instantly, and remove any stored account.

---

## User Flows

**Add Account** — User clicks "+ Add another account" in the navbar dropdown. The app initiates a new Auth0 OIDC challenge with `prompt=select_account` (forces Auth0 to show account selection) while keeping the current session intact. After authenticating, both accounts are accessible; the newly added account becomes active (matching Google's behavior).

**Switch Account** — User clicks "Switch" next to any stored account. The app reconstructs a `ClaimsPrincipal` from the stored claims snapshot and calls `SignInAsync` on the cookie scheme — no round-trip to Auth0 needed.

**Remove Account** — User clicks the × button next to any account. If it was the active account, the app auto-switches to the next most-recently-added account, or triggers a full logout if no accounts remain.

---

## Architecture

ASP.NET Core only supports one active authenticated user at a time (the standard `.AspNetCore.Cookies` auth cookie). To hold multiple accounts, a **second encrypted sidecar cookie** (`Auth0AccountSwitcher`) stores a JSON list of all known accounts (claims snapshots only — no tokens).

`IDataProtectionProvider` (already registered in the default ASP.NET Core pipeline) encrypts the sidecar with zero new NuGet packages.

```
Active account  ──►  Standard auth cookie (.AspNetCore.Cookies)
All accounts    ──►  Sidecar cookie (Auth0AccountSwitcher, encrypted JSON)
```

When adding: `OnTokenValidated` OIDC event always writes the newly authenticated user into the sidecar.  
When switching: load account from sidecar → reconstruct `ClaimsPrincipal` → `SignInAsync`.

---

## Files to Create

| File | Purpose |
|---|---|
| `Models/AccountInfo.cs` | Account data model + `SerializedClaim` record + `FromClaims` factory |
| `Services/IAccountSwitcherService.cs` | Service interface |
| `Services/AccountSwitcherService.cs` | Encrypted-cookie implementation using `IDataProtectionProvider` |

## Files to Modify

| File | Change |
|---|---|
| `Program.cs` | Register service; add `OnTokenValidated` + `OnRedirectToIdentityProvider` OIDC event handlers |
| `Controllers/AccountController.cs` | Constructor injection; add `AddAccount`, `SwitchAccount`, `RemoveAccount` actions; clear sidecar on `Logout` |
| `Views/Shared/_Layout.cshtml` | Replace right-side nav with Bootstrap 5 dropdown account switcher |
| `wwwroot/css/site.css` | Add `.account-avatar` and `.account-switcher-menu` styles |

---

## Data Model — `Models/AccountInfo.cs`

```csharp
public record SerializedClaim(string Type, string Value);

public class AccountInfo
{
    public string UserId   { get; set; } = string.Empty;  // "sub" claim
    public string Name     { get; set; } = string.Empty;  // "name" claim
    public string Email    { get; set; } = string.Empty;  // "email" claim
    public string? Picture { get; set; }                  // "picture" claim (nullable)
    public List<SerializedClaim> Claims { get; set; } = new();
    public DateTime AddedAt { get; set; }

    public static AccountInfo FromClaims(IEnumerable<Claim> claims, DateTime addedAt) { ... }
}
```

`List<SerializedClaim>` (not `Dictionary`) is used to support multi-value claims like `amr`.

Claims captured per account: `sub`, `name`, `email`, `email_verified`, `picture`, `nickname`, `http://schemas.microsoft.com/identity/claims/identityprovider`, `amr`.

---

## Service — `Services/AccountSwitcherService.cs`

```csharp
public interface IAccountSwitcherService
{
    List<AccountInfo> GetAllAccounts(HttpContext context);
    AccountInfo? GetAccount(HttpContext context, string userId);
    void AddOrUpdateAccount(HttpContext context, AccountInfo account);
    void RemoveAccount(HttpContext context, string userId);
    string? GetActiveUserId(HttpContext context);
}
```

Implementation details:
- Injects `IDataProtectionProvider`; creates protector with purpose `"Auth0Example.AccountSwitcher.v1"`.
- Cookie: name `Auth0AccountSwitcher`, `HttpOnly=true`, `Secure=true`, `SameSite=Strict`.
- `GetAllAccounts`: read cookie → `Unprotect` → `JsonSerializer.Deserialize`. Returns `[]` on any exception (graceful degradation on key rotation — user stays logged in but switcher resets).
- `AddOrUpdateAccount`: removes any existing entry with same `UserId` first (deduplication), then appends. Handles "same user logs in twice" cleanly.
- `RemoveAccount`: removes by `UserId`; deletes cookie entirely when list becomes empty.
- `GetActiveUserId`: reads `context.User.FindFirst("sub")?.Value`.

---

## `Program.cs` Changes

Register service before `builder.Build()`:
```csharp
builder.Services.AddScoped<IAccountSwitcherService, AccountSwitcherService>();
```

Extend the existing `options.Events` block inside `AddOpenIdConnect`:
```csharp
OnRedirectToIdentityProvider = context =>
{
    // Append prompt=select_account when adding an account
    if (context.Properties.Items.ContainsKey("add_account"))
        context.ProtocolMessage.Prompt = "select_account";
    return Task.CompletedTask;
},

OnTokenValidated = context =>
{
    // Always sync the authenticated user into the sidecar cookie
    if (context.Principal is not null)
    {
        var switcher = context.HttpContext.RequestServices
            .GetRequiredService<IAccountSwitcherService>();
        var account = AccountInfo.FromClaims(context.Principal.Claims, DateTime.UtcNow);
        switcher.AddOrUpdateAccount(context.HttpContext, account);
    }
    return Task.CompletedTask;
}
```

---

## Controller Changes — `Controllers/AccountController.cs`

Add constructor injection of `IAccountSwitcherService`.

**AddAccount** — OIDC challenge with `add_account` marker:
```csharp
[Authorize]
public IActionResult AddAccount()
{
    var props = new AuthenticationProperties { RedirectUri = Url.Action("Index", "Home") };
    props.Items["add_account"] = "true";
    return Challenge(props, OpenIdConnectDefaults.AuthenticationScheme);
}
```
Flow: `AddAccount` → Auth0 (`prompt=select_account`) → `/callback` (OIDC fires `OnTokenValidated`, writes new account to sidecar, makes new account active) → `Home/Index`.

**SwitchAccount** — reconstruct `ClaimsPrincipal` from sidecar:
```csharp
[Authorize]
[HttpGet]
public async Task<IActionResult> SwitchAccount(string userId)
{
    var account = _switcher.GetAccount(HttpContext, userId);
    if (account is null) return RedirectToAction("Index", "Home");

    var claims = account.Claims.Select(c => new Claim(c.Type, c.Value)).ToList();
    var identity = new ClaimsIdentity(claims,
        CookieAuthenticationDefaults.AuthenticationScheme, nameType: "name", roleType: null);
    await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme,
        new ClaimsPrincipal(identity));

    return RedirectToAction("Index", "Home");
}
```

**RemoveAccount** — POST with anti-forgery token:
```csharp
[Authorize]
[HttpPost]
[ValidateAntiForgeryToken]
public async Task<IActionResult> RemoveAccount(string userId)
{
    var activeId  = _switcher.GetActiveUserId(HttpContext);
    var remaining = _switcher.GetAllAccounts(HttpContext).Where(a => a.UserId != userId).ToList();
    _switcher.RemoveAccount(HttpContext, userId);

    if (userId == activeId)
    {
        if (remaining.Count > 0)
            return RedirectToAction("SwitchAccount",
                new { userId = remaining.OrderByDescending(a => a.AddedAt).First().UserId });
        return RedirectToAction("Logout");
    }
    return RedirectToAction("Index", "Home");
}
```

**Logout modification** — add before existing `SignOutAsync` calls:
```csharp
Response.Cookies.Delete("Auth0AccountSwitcher");
```

---

## UI — `Views/Shared/_Layout.cshtml`

Add at file top:
```cshtml
@inject Auth0Example.Services.IAccountSwitcherService AccountSwitcher
```

Replace the right-side `<ul class="navbar-nav">` block with a Bootstrap 5 dropdown:
- Avatar: shows `<img>` if `Picture` URL available, otherwise a colored circle with the user's first initial.
- Active account shown at top with a green checkmark (✓).
- Other accounts listed below with "Switch" and "×" (remove) buttons.
- "Add another account" link at bottom.
- "Sign out" link clears everything.

---

## CSS — `wwwroot/css/site.css`

```css
.account-avatar {
    width: 32px;
    height: 32px;
    border-radius: 50%;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: 0.75rem;
    font-weight: 600;
    color: white;
    flex-shrink: 0;
    object-fit: cover;
}

.account-switcher-menu {
    min-width: 280px;
}
```

---

## Implementation Order

1. `Models/AccountInfo.cs`
2. `Services/IAccountSwitcherService.cs` + `Services/AccountSwitcherService.cs`
3. `Program.cs` — service registration + OIDC events
4. `Controllers/AccountController.cs` — new actions + Logout update
5. `Views/Shared/_Layout.cshtml` — dropdown UI
6. `wwwroot/css/site.css` — avatar styles

---

## Verification Steps

1. `dotnet run` → open `https://localhost:7083`
2. Login as account A → navbar shows dropdown with A + checkmark
3. Click "+ Add another account" → Auth0 shows account selector → login as B → both accounts in dropdown, B is active
4. Click "Switch" on account A → `User.Identity.Name` updates to A
5. Click × on account A → A removed; B stays active
6. Click × on the last remaining account → full logout triggered
7. Add account A twice → sidecar deduplicates; only one entry for A

---

## Known Limitations

- **Tokens after switch**: The Tokens page only shows token data for the account that was active during the last OIDC exchange. Accounts switched from the sidecar will show empty tokens (their OIDC session is not restored, only claims).
- **Cookie size**: Each account is ~300–600 bytes encrypted. Practical limit is ~5–6 concurrent accounts before approaching the browser's 4KB per-cookie cap.
- **Data Protection key rotation**: If the server's Data Protection key ring rotates, the sidecar cookie becomes unreadable. Users remain authenticated (via the standard auth cookie) but the switcher resets — they must re-add other accounts. This is graceful degradation by design.
- **`prompt=select_account`**: Requires Auth0 Universal Login (New). Classic Universal Login tenants may need `prompt=login` instead (forces full credential re-entry).

---

## SSO Applications and External IdP Session Mismatch

### The Problem

Account switching in this app is **local only** — it swaps ASP.NET Core cookies but does not touch the external IdP (Okta, ADFS, etc.) session. External IdPs maintain their own independent browser session and only remember the **last authenticated user**.

```
App local switch (A → B)     External IdP session
─────────────────────────     ──────────────────────
Active account = B            Okta session = A  ← mismatch
```

When the user clicks an SSO link to Xpressdocs, the browser is redirected through Auth0 → Okta. Okta uses its own current session (Account A) — not the account active in this app (Account B). The user lands in Xpressdocs as the **wrong person**.

This is a fundamental constraint: the app's cookie-based switcher and the IdP's server-side session are two separate state stores with no automatic synchronisation.

---

### Option 1 — Re-authenticate at the IdP Before Launching the SSO App (Recommended)

Instead of a direct `<a href>` to the Xpressdocs URL, route every SSO link through a server-side endpoint that triggers a fresh OIDC challenge, then redirects to the SSO URL after Auth0/Okta confirms the right user.

```
User clicks "Xpressdocs"
  → GET /Account/LaunchSso?app=Xpressdocs
    → Challenge(prompt=login, login_hint={activeEmail}, redirectUri=/Account/SsoCallback?app=Xpressdocs)
      → Auth0 → Okta (Okta forces login or fast-tracks the matching session)
        → /Account/SsoCallback
          → redirect to Xpressdocs SSO URL
```

**Implementation sketch:**

```csharp
// AccountController.cs
[Authorize]
public IActionResult LaunchSso(string app)
{
    var ssoUrl   = _config[$"SSOApplications:Xpressdocs:{app}:Url"];
    var email    = User.FindFirst("email")?.Value ?? "";
    var props    = new AuthenticationProperties
    {
        RedirectUri = Url.Action("SsoCallback", new { app })
    };
    props.Items["sso_target"] = ssoUrl;
    props.Items["login_hint"] = email;
    return Challenge(props, OpenIdConnectDefaults.AuthenticationScheme);
}

[Authorize]
public IActionResult SsoCallback(string app)
{
    var ssoUrl = HttpContext.AuthenticateAsync()
                            .Result.Properties?.Items["sso_target"];
    return Redirect(ssoUrl ?? "/");
}
```

```csharp
// Program.cs — OnRedirectToIdentityProvider
if (context.Properties.Items.TryGetValue("login_hint", out var hint))
    context.ProtocolMessage.LoginHint = hint;  // passed to Auth0 → Okta
```

**Pros:** Okta session is always correct before the SSO app opens. Works with any SAML/OIDC SP.

**Cons:** Every SSO link click triggers a full Auth0 → Okta round-trip (~1–3 seconds). If Okta already has the right session it will be near-instant (no credential re-entry); if not, the user must log in again.

---

### Option 2 — Silent Token Check Before Launch (`prompt=none`)

Before opening the SSO app, attempt a silent OIDC re-authentication (`prompt=none`) using the `id_token_hint` of the active account. If Okta confirms the session matches, proceed. If it fails (wrong user or no session), fall back to Option 1.

```
Click "Xpressdocs"
  → Silent check: /authorize?prompt=none&id_token_hint={storedIdToken}
    → Success (Okta session already matches) → open SSO URL
    → Failure (login_required / session mismatch) → full re-auth (Option 1)
```

**Pros:** Fast path when the Okta session already matches (most common case if the user just logged in). Full re-auth only when actually needed.

**Cons:** Requires a hidden iframe or a redirect-and-back for the silent check. `prompt=none` is blocked by some browsers' third-party cookie restrictions (Safari ITP, Chrome Privacy Sandbox). Auth0 must have `prompt=none` enabled on the connection.

---

### Option 3 — Back-Channel Logout + Force Re-Login on Switch

When the user switches accounts in the app, immediately trigger an Auth0/Okta logout of the *previous* account's external session, then perform a fresh login for the *new* account. Effectively turns every local switch into a full OIDC round-trip.

```
Switch A → B
  → POST /connect/logout (back-channel, invalidate A's Okta session)
  → Challenge(login_hint=B_email, prompt=login) to Auth0 → Okta
  → Normal callback, both accounts updated in registry
```

**Pros:** Okta session is always exactly in sync with the app's active account. No mismatch is possible.

**Cons:** Highest latency — every account switch requires two network calls (logout + login) plus two Auth0/Okta round-trips. Destroys the "instant local switch" UX benefit. Back-channel logout requires Auth0 OIDC logout endpoint support and correct `post_logout_redirect_uri` configuration.

---

### Option 4 — Accept the Mismatch, Warn the User

For organisations where the Okta session mismatch is acceptable (e.g. internal tooling, single shared Okta tenant), surface the limitation in the UI rather than solving it technically.

Show a banner near SSO links when the app's active account differs from the last Okta-authenticated account:

```
⚠ The SSO link will open as [account A email] — the last account
  authenticated through Okta. To open as [account B email], switch
  to that account and log in again before clicking this link.
```

**Pros:** Zero engineering cost. Honest about the constraint.

**Cons:** Confusing for end users. Not acceptable if different Okta accounts have different entitlements in the SSO app (e.g. different Xpressdocs tenants).

---

### Option 5 — Separate Browser Profiles per Account

Direct users to use separate browser profiles (Chrome Profiles, Firefox Containers, Edge Profiles) for each external-IdP account. Each profile maintains its own independent Okta session with no cross-contamination.

**Pros:** No code required. Completely reliable isolation.

**Cons:** Not a product solution. Operationally impractical for end users who need to compare data across accounts in the same window.

---

### Recommendation Summary

| Option | Okta session accuracy | UX impact | Implementation effort |
|---|---|---|---|
| 1 — Re-auth on SSO launch | ✅ Always correct | One redirect per SSO click | Low |
| 2 — Silent check + fallback | ✅ Usually instant | Near-zero on fast path | Medium |
| 3 — Re-auth on every switch | ✅ Always correct | Every switch = full redirect | High |
| 4 — UI warning only | ⚠ Can mismatch | Banner/tooltip only | Very low |
| 5 — Separate browser profiles | ✅ Always correct | Operational burden on users | Zero |

**Start with Option 1** (`LaunchSso` redirect endpoint). It guarantees correctness with minimal code, and the extra round-trip is only paid when the user explicitly opens an SSO app — not on every account switch. Add `login_hint` so Okta can fast-track the right session without prompting for credentials when possible.
