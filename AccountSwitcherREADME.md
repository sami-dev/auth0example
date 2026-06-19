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
