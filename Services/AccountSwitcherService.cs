using System.Text.Json;
using Auth0Example.Models;
using Microsoft.AspNetCore.DataProtection;

namespace Auth0Example.Services;

public class AccountSwitcherService : IAccountSwitcherService
{
    private const string CookieName = "Auth0AccountSwitcher";
    private const string PurposeString = "Auth0Example.AccountSwitcher.v1";
    private const int MaxAccounts = 5;

    private readonly IDataProtector _protector;
    private readonly ILogger<AccountSwitcherService> _logger;

    public AccountSwitcherService(IDataProtectionProvider dataProtectionProvider,
        ILogger<AccountSwitcherService> logger)
    {
        _protector = dataProtectionProvider.CreateProtector(PurposeString);
        _logger = logger;
    }

    public List<AccountInfo> GetAllAccounts(HttpContext context)
    {
        // Check the same-request cache first. The middleware (or OnTokenValidated) may have
        // written the sidecar cookie to the *response* this request, but the browser won't
        // echo it back in Request.Cookies until the next request. Items gives us the data
        // immediately so the layout renders correctly on the very first request after login.
        if (context.Items.TryGetValue(CookieName, out var cached) && cached is List<AccountInfo> list)
        {
            Console.WriteLine($"[AccountSwitcher] GetAllAccounts — returning {list.Count} account(s) from Items cache:");
            foreach (var a in list)
                Console.WriteLine($"  sub={a.UserId}  name={a.Name}  email={a.Email}");
            return list;
        }

        if (!context.Request.Cookies.TryGetValue(CookieName, out var encrypted)
            || string.IsNullOrEmpty(encrypted))
        {
            Console.WriteLine("[AccountSwitcher] GetAllAccounts — cookie absent, returning []");
            return new List<AccountInfo>();
        }

        try
        {
            var json = _protector.Unprotect(encrypted);
            var result = JsonSerializer.Deserialize<List<AccountInfo>>(json) ?? [];
            Console.WriteLine($"[AccountSwitcher] GetAllAccounts — returning {result.Count} account(s) from cookie:");
            foreach (var a in result)
                Console.WriteLine($"  sub={a.UserId}  name={a.Name}  email={a.Email}");
            return result;
        }
        catch (Exception ex)
        {
            // Most common cause: Data Protection keys rotated (app restart) — old cookie can't be decrypted.
            // Cache an empty list in Items so any subsequent GetAllAccounts calls within this same
            // request (e.g. the one inside AddOrUpdateAccount) don't re-read the same bad cookie
            // value and throw a second time. The recovery middleware will repopulate from claims.
            _logger.LogWarning(ex, "Failed to decrypt {Cookie}; resetting. Check Data Protection key persistence.", CookieName);
            var empty = new List<AccountInfo>();
            context.Items[CookieName] = empty;
            context.Response.Cookies.Delete(CookieName);
            return empty;
        }
    }

    public AccountInfo? GetAccount(HttpContext context, string userId)
        => GetAllAccounts(context).FirstOrDefault(a => a.UserId == userId);

    public void AddOrUpdateAccount(HttpContext context, AccountInfo account)
    {
        if (string.IsNullOrEmpty(account.UserId))
        {
            Console.WriteLine("[AccountSwitcher] AddOrUpdateAccount — skipped, UserId is null/empty");
            return;
        }

        Console.WriteLine($"[AccountSwitcher] AddOrUpdateAccount — upserting sub={account.UserId}  name={account.Name}  email={account.Email}");

        var accounts = GetAllAccounts(context);
        accounts.RemoveAll(a => a.UserId == account.UserId); // deduplicate by sub

        // Drop the oldest entry when at the limit so we never exceed MaxAccounts
        while (accounts.Count >= MaxAccounts)
            accounts.Remove(accounts.OrderBy(a => a.AddedAt).First());

        accounts.Add(account);

        Console.WriteLine($"[AccountSwitcher] AddOrUpdateAccount — cookie will contain {accounts.Count} account(s):");
        foreach (var a in accounts)
            Console.WriteLine($"  sub={a.UserId}  name={a.Name}  email={a.Email}");

        context.Items[CookieName] = accounts; // make visible within this request
        WriteCookie(context, accounts);
    }

    public void RemoveAccount(HttpContext context, string userId)
    {
        Console.WriteLine($"[AccountSwitcher] RemoveAccount — removing sub={userId}");

        var accounts = GetAllAccounts(context);
        accounts.RemoveAll(a => a.UserId == userId);

        context.Items[CookieName] = accounts; // keep Items in sync

        if (accounts.Count == 0)
        {
            Console.WriteLine("[AccountSwitcher] RemoveAccount — no accounts left, deleting cookie");
            context.Response.Cookies.Delete(CookieName);
        }
        else
        {
            Console.WriteLine($"[AccountSwitcher] RemoveAccount — {accounts.Count} account(s) remaining:");
            foreach (var a in accounts)
                Console.WriteLine($"  sub={a.UserId}  name={a.Name}  email={a.Email}");
            WriteCookie(context, accounts);
        }
    }

    public string? GetActiveUserId(HttpContext context)
        => context.User.FindFirst("sub")?.Value;

    private void WriteCookie(HttpContext context, List<AccountInfo> accounts)
    {
        Console.WriteLine($"[AccountSwitcher] WriteCookie — {accounts.Count} account(s):");
        foreach (var a in accounts)
            Console.WriteLine($"  sub={a.UserId}  name={a.Name}  email={a.Email}  addedAt={a.AddedAt:O}");

        var json = JsonSerializer.Serialize(accounts);
        var encrypted = _protector.Protect(json);

        context.Response.Cookies.Append(CookieName, encrypted, new CookieOptions
        {
            HttpOnly = true,
            Secure   = context.Request.IsHttps, // false on http://localhost, true in production
            // Lax (not Strict) is required: the Auth0 callback is a cross-site top-level GET,
            // and Strict would suppress the cookie on that request, causing GetAllAccounts to
            // return [] and overwrite the existing account list with only the new account.
            SameSite = SameSiteMode.Lax,
            Path     = "/"
        });
    }
}
