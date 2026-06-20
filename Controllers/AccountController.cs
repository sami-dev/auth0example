using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Auth0Example.Models;
using Auth0Example.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Auth0Example.Controllers;

public class AccountController : Controller
{
    private readonly IAccountCookieService _cookies;

    public AccountController(IAccountCookieService cookies) => _cookies = cookies;

    public IActionResult Login(string returnUrl = "/")
        => Challenge(new AuthenticationProperties { RedirectUri = returnUrl },
                     OpenIdConnectDefaults.AuthenticationScheme);

    // Forces a new Auth0 login so the user can pick a different account,
    // without signing out of the current one.
    [Authorize]
    public IActionResult AddAccount()
    {
        var props = new AuthenticationProperties { RedirectUri = Url.Action("Index", "Home") };
        props.Items["add_account"] = "true";
        return Challenge(props, OpenIdConnectDefaults.AuthenticationScheme);
    }

    // Switches the active session to a stored account by reading its saved id_token,
    // reconstructing the ClaimsPrincipal, and calling SignInAsync.
    // When called via fetch (X-Requested-With: XMLHttpRequest) returns 200/error so
    // the JS can broadcast ACCOUNT_SWITCHED before navigating; otherwise redirects.
    [Authorize]
    [HttpGet]
    public async Task<IActionResult> SwitchAccount(string personId)
    {
        bool isAjax = Request.Headers["X-Requested-With"] == "XMLHttpRequest";

        var tokens = _cookies.ReadAccountTokens(HttpContext, personId);
        if (tokens is null)
            return isAjax ? BadRequest("No stored token for this account.") : RedirectToAction("Index", "Home");

        // Parse the stored id_token to reconstruct claims without re-validating
        // (the token was already validated by Auth0 at login time).
        var handler = new JwtSecurityTokenHandler();
        var jwt     = handler.ReadJwtToken(tokens.IdToken);

        var identity = new ClaimsIdentity(
            jwt.Claims,
            CookieAuthenticationDefaults.AuthenticationScheme,
            nameType: "name",
            roleType: ClaimTypes.Role);

        await HttpContext.SignInAsync(
            CookieAuthenticationDefaults.AuthenticationScheme,
            new ClaimsPrincipal(identity),
            new AuthenticationProperties { IsPersistent = false });

        // Promote this account's tokens to the authentication-token cookie.
        _cookies.WriteAuthToken(HttpContext, tokens);

        // Mark this account as current in the registry (clears iscurrent on all others).
        _cookies.SetCurrentAccount(HttpContext, personId);

        return isAjax ? Ok() : RedirectToAction("Index", "Home");
    }

    // Removes a stored account. If it was the active account, auto-switches to
    // the most-recently-added remaining account, or logs out if none remain.
    [Authorize]
    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult RemoveAccount(string personId)
    {
        var activePid = _cookies.GetActivePersonId(HttpContext);
        var remaining = _cookies.GetRegistry(HttpContext)
            .Where(e => e.PersonId != personId)
            .ToList();

        _cookies.RemoveFromRegistry(HttpContext, personId);
        _cookies.DeleteAccountTokens(HttpContext, personId);

        if (personId == activePid)
        {
            if (remaining.Count > 0)
                return RedirectToAction("SwitchAccount", new { personId = remaining.Last().PersonId });

            return RedirectToAction("Logout");
        }

        return RedirectToAction("Index", "Home");
    }

    [AllowAnonymous]
    [HttpGet]
    public async Task<IActionResult> Logout()
    {
        var callbackUrl = Url.Action("Index", "Home", values: null, protocol: Request.Scheme);

        // Delete all three cookie types for every stored account.
        var registry = _cookies.GetRegistry(HttpContext);
        foreach (var entry in registry)
            _cookies.DeleteAccountTokens(HttpContext, entry.PersonId);

        _cookies.DeleteAuthToken(HttpContext);
        Response.Cookies.Delete(AccountCookieService.RegistryCookie);

        await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        await HttpContext.SignOutAsync(OpenIdConnectDefaults.AuthenticationScheme,
            new AuthenticationProperties { RedirectUri = callbackUrl });

        return new EmptyResult();
    }

    [Authorize]
    public IActionResult AccountRegistry()
    {
        var registry  = _cookies.GetRegistry(HttpContext);
        var activePid = _cookies.GetActivePersonId(HttpContext);
        var rawCookie = HttpContext.Request.Cookies[AccountCookieService.RegistryCookie] ?? "";
        ViewData["ActivePersonId"]    = activePid;
        ViewData["CookieSizeBytes"]   = System.Text.Encoding.UTF8.GetByteCount(rawCookie);
        ViewData["EncryptRegistry"]   = HttpContext.RequestServices
            .GetRequiredService<IConfiguration>()
            .GetValue<bool>("AccountSwitcher:EncryptAccountRegistry");
        return View(registry);
    }

    [AllowAnonymous]
    public IActionResult AccessDenied() => View();

    [Authorize]
    public IActionResult Claims() => View();

    [Authorize]
    public async Task<IActionResult> Tokens()
    {
        // Read from our authentication-token cookie first; fall back to SaveTokens store.
        var authTokens = _cookies.ReadAuthToken(HttpContext);
        ViewData["IdToken"]     = authTokens?.IdToken     ?? await HttpContext.GetTokenAsync("id_token");
        ViewData["AccessToken"] = authTokens?.AccessToken ?? await HttpContext.GetTokenAsync("access_token");
        return View();
    }
}
