using System.Text.Json;
using Auth0Example.Models;
using Microsoft.AspNetCore.DataProtection;

namespace Auth0Example.Services;

public class AccountCookieService : IAccountCookieService
{
    public const string AuthTokenCookie    = "authentication-token";
    public const string RegistryCookie     = "account-registry";
    public const string AccountTokenPrefix = "account-token-";
    private const int MaxAccounts = 5;

    private readonly IDataProtector _protector;
    private readonly bool _encryptRegistry;
    private readonly ILogger<AccountCookieService> _logger;

    public AccountCookieService(
        IDataProtectionProvider dpProvider,
        IConfiguration config,
        ILogger<AccountCookieService> logger)
    {
        _protector = dpProvider.CreateProtector("Auth0Example.AccountCookies.v1");
        _encryptRegistry = config.GetValue<bool>("AccountSwitcher:EncryptAccountRegistry");
        _logger = logger;
    }

    // ── account-registry ─────────────────────────────────────────────────────

    public List<AccountRegistryEntry> GetRegistry(HttpContext context)
    {
        if (context.Items.TryGetValue(RegistryCookie, out var cached) && cached is List<AccountRegistryEntry> hit)
        {
            Console.WriteLine($"[Cookies] GetRegistry — {hit.Count} account(s) from Items cache");
            return hit;
        }

        if (!context.Request.Cookies.TryGetValue(RegistryCookie, out var raw) || string.IsNullOrEmpty(raw))
        {
            Console.WriteLine("[Cookies] GetRegistry — cookie absent, returning []");
            return [];
        }

        try
        {
            var json = _encryptRegistry ? _protector.Unprotect(raw) : raw;
            var result = JsonSerializer.Deserialize<List<AccountRegistryEntry>>(json) ?? [];
            Console.WriteLine($"[Cookies] GetRegistry — {result.Count} account(s) from cookie:");
            foreach (var e in result)
                Console.WriteLine($"  pid={e.PersonId}  sub={e.Sub}  name={e.Name}  email={e.Email}  status={e.Status}  iscurrent={e.IsCurrent}");
            return result;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to read {Cookie}; resetting.", RegistryCookie);
            var empty = new List<AccountRegistryEntry>();
            context.Items[RegistryCookie] = empty;
            context.Response.Cookies.Delete(RegistryCookie);
            return empty;
        }
    }

    public AccountRegistryEntry? GetRegistryEntry(HttpContext context, string personId)
        => GetRegistry(context).FirstOrDefault(e => e.PersonId == personId);

    public void AddOrUpdateRegistry(HttpContext context, AccountRegistryEntry entry)
    {
        Console.WriteLine($"[Cookies] AddOrUpdateRegistry — pid={entry.PersonId}  sub={entry.Sub}  name={entry.Name}  status={entry.Status}  iscurrent={entry.IsCurrent}");

        var list = GetRegistry(context);
        list.RemoveAll(e => e.PersonId == entry.PersonId);

        while (list.Count >= MaxAccounts)
            list.RemoveAt(0); // drop oldest (first in list)

        // If the incoming entry is marked current, clear the flag on all others.
        if (entry.IsCurrent == "yes")
            foreach (var e in list) e.IsCurrent = "no";

        list.Add(entry);

        Console.WriteLine($"[Cookies] AddOrUpdateRegistry — registry now has {list.Count} account(s):");
        foreach (var e in list)
            Console.WriteLine($"  pid={e.PersonId}  sub={e.Sub}  name={e.Name}  status={e.Status}  iscurrent={e.IsCurrent}");

        context.Items[RegistryCookie] = list;
        WriteRegistryCookie(context, list);
    }

    public void RemoveFromRegistry(HttpContext context, string personId)
    {
        Console.WriteLine($"[Cookies] RemoveFromRegistry — pid={personId}");

        var list = GetRegistry(context);
        list.RemoveAll(e => e.PersonId == personId);
        context.Items[RegistryCookie] = list;

        if (list.Count == 0)
        {
            Console.WriteLine("[Cookies] RemoveFromRegistry — registry empty, deleting cookie");
            context.Response.Cookies.Delete(RegistryCookie);
        }
        else
        {
            Console.WriteLine($"[Cookies] RemoveFromRegistry — {list.Count} account(s) remaining");
            WriteRegistryCookie(context, list);
        }
    }

    // ── account-token-{personId} ─────────────────────────────────────────────

    public void WriteAccountTokens(HttpContext context, string personId, AccountTokens tokens)
    {
        Console.WriteLine($"[Cookies] WriteAccountTokens — pid={personId}");
        var cookieName = AccountTokenPrefix + personId;
        context.Response.Cookies.Append(cookieName, Protect(tokens), DefaultOptions(context));
    }

    public AccountTokens? ReadAccountTokens(HttpContext context, string personId)
    {
        var cookieName = AccountTokenPrefix + personId;
        if (!context.Request.Cookies.TryGetValue(cookieName, out var raw) || string.IsNullOrEmpty(raw))
        {
            Console.WriteLine($"[Cookies] ReadAccountTokens — cookie absent for pid={personId}");
            return null;
        }
        return Unprotect<AccountTokens>(raw, cookieName);
    }

    public void DeleteAccountTokens(HttpContext context, string personId)
    {
        Console.WriteLine($"[Cookies] DeleteAccountTokens — pid={personId}");
        context.Response.Cookies.Delete(AccountTokenPrefix + personId);
    }

    // ── authentication-token ─────────────────────────────────────────────────

    public void WriteAuthToken(HttpContext context, AccountTokens tokens)
    {
        Console.WriteLine("[Cookies] WriteAuthToken");
        context.Response.Cookies.Append(AuthTokenCookie, Protect(tokens), DefaultOptions(context));
    }

    public AccountTokens? ReadAuthToken(HttpContext context)
    {
        if (!context.Request.Cookies.TryGetValue(AuthTokenCookie, out var raw) || string.IsNullOrEmpty(raw))
        {
            Console.WriteLine("[Cookies] ReadAuthToken — cookie absent");
            return null;
        }
        return Unprotect<AccountTokens>(raw, AuthTokenCookie);
    }

    public void DeleteAuthToken(HttpContext context)
    {
        Console.WriteLine("[Cookies] DeleteAuthToken");
        context.Response.Cookies.Delete(AuthTokenCookie);
    }

    // ── helpers ───────────────────────────────────────────────────────────────

    public string? GetActivePersonId(HttpContext context)
    {
        var sub = context.User.FindFirst("sub")?.Value;
        if (string.IsNullOrEmpty(sub)) return null;
        return GetRegistry(context).FirstOrDefault(e => e.Sub == sub)?.PersonId;
    }

    public void SetCurrentAccount(HttpContext context, string personId)
    {
        var list = GetRegistry(context);
        foreach (var e in list)
            e.IsCurrent = e.PersonId == personId ? "yes" : "no";
        Console.WriteLine($"[Cookies] SetCurrentAccount — pid={personId} marked as current");
        context.Items[RegistryCookie] = list;
        WriteRegistryCookie(context, list);
    }

    // ── private ───────────────────────────────────────────────────────────────

    private void WriteRegistryCookie(HttpContext context, List<AccountRegistryEntry> list)
    {
        var json = JsonSerializer.Serialize(list);
        var value = _encryptRegistry ? _protector.Protect(json) : json;
        Console.WriteLine($"[Cookies] WriteRegistryCookie — encrypted={_encryptRegistry}  value={(_encryptRegistry ? "(encrypted)" : value)}");
        context.Response.Cookies.Append(RegistryCookie, value, DefaultOptions(context));
    }

    private string Protect<T>(T obj)
    {
        var json = JsonSerializer.Serialize(obj);
        return _protector.Protect(json);
    }

    private T? Unprotect<T>(string raw, string cookieName)
    {
        try
        {
            var json = _protector.Unprotect(raw);
            return JsonSerializer.Deserialize<T>(json);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to decrypt {Cookie}.", cookieName);
            return default;
        }
    }

    private static CookieOptions DefaultOptions(HttpContext context) => new()
    {
        HttpOnly = true,
        Secure   = context.Request.IsHttps,
        SameSite = SameSiteMode.Lax,
        Path     = "/"
    };
}
