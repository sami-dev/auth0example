using Auth0Example.Models;

namespace Auth0Example.Services;

public interface IAccountSwitcherService
{
    List<AccountInfo> GetAllAccounts(HttpContext context);
    AccountInfo? GetAccount(HttpContext context, string userId);
    void AddOrUpdateAccount(HttpContext context, AccountInfo account);
    void RemoveAccount(HttpContext context, string userId);
    string? GetActiveUserId(HttpContext context);
}
