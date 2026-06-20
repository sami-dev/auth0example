using Auth0Example.Models;

namespace Auth0Example.Services;

public interface IAccountCookieService
{
    // ── account-registry cookie ───────────────────────────────────────────────
    // JSON array of PersonId/name/email/imageUrl/status.
    // Unencrypted by default (readable in dev tools); encrypted in prod via
    // AccountSwitcher:EncryptAccountRegistry in appsettings.

    List<AccountRegistryEntry> GetRegistry(HttpContext context);
    AccountRegistryEntry? GetRegistryEntry(HttpContext context, string personId);
    void AddOrUpdateRegistry(HttpContext context, AccountRegistryEntry entry);
    void RemoveFromRegistry(HttpContext context, string personId);

    // ── account-token-{personId} cookies ─────────────────────────────────────
    // One encrypted cookie per added account; holds that account's id+access tokens.

    void WriteAccountTokens(HttpContext context, string personId, AccountTokens tokens);
    AccountTokens? ReadAccountTokens(HttpContext context, string personId);
    void DeleteAccountTokens(HttpContext context, string personId);

    // ── authentication-token cookie ───────────────────────────────────────────
    // Encrypted cookie holding the currently active user's id+access tokens.

    void WriteAuthToken(HttpContext context, AccountTokens tokens);
    AccountTokens? ReadAuthToken(HttpContext context);
    void DeleteAuthToken(HttpContext context);

    // ── helpers ───────────────────────────────────────────────────────────────

    // Returns the PersonId of the currently signed-in user (looked up via sub claim → registry).
    string? GetActivePersonId(HttpContext context);

    // Marks personId as IsCurrent="yes" in the registry and clears all others.
    void SetCurrentAccount(HttpContext context, string personId);
}
