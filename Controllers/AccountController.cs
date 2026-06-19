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
    private readonly IAccountSwitcherService _switcher;

    public AccountController(IAccountSwitcherService switcher)
    {
        _switcher = switcher;
    }

    public IActionResult Login(string returnUrl = "/")
    {
        var authenticationProperties = new AuthenticationProperties
        {
            RedirectUri = returnUrl
        };

        return Challenge(authenticationProperties, OpenIdConnectDefaults.AuthenticationScheme);
    }

    // Initiates an Auth0 login with prompt=select_account so the user can pick
    // a different account without signing out of the current one.55
    [Authorize]
    public IActionResult AddAccount()
    {
        var properties = new AuthenticationProperties
        {
            RedirectUri = Url.Action("Index", "Home")
        };
        properties.Items["add_account"] = "true";
        return Challenge(properties, OpenIdConnectDefaults.AuthenticationScheme);
    }

    // Switches the active session to a stored account by reconstructing its
    // ClaimsPrincipal from the sidecar cookie and calling SignInAsync.
    [Authorize]
    [HttpGet]
    public async Task<IActionResult> SwitchAccount(string userId)
    {
        var account = _switcher.GetAccount(HttpContext, userId);
        if (account is null)
            return RedirectToAction("Index", "Home");

        var claims = account.Claims.Select(c => new Claim(c.Type, c.Value)).ToList();
        var identity = new ClaimsIdentity(
            claims,
            CookieAuthenticationDefaults.AuthenticationScheme,
            nameType: "name",
            roleType: ClaimTypes.Role);

        await HttpContext.SignInAsync(
            CookieAuthenticationDefaults.AuthenticationScheme,
            new ClaimsPrincipal(identity),
            new AuthenticationProperties { IsPersistent = false });

        return RedirectToAction("Index", "Home");
    }

    // Removes a stored account. If it was the active account, auto-switches to
    // the next most-recently-added account, or logs out if none remain.
    [Authorize]
    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult RemoveAccount(string userId)
    {
        var activeId = _switcher.GetActiveUserId(HttpContext);
        var remaining = _switcher.GetAllAccounts(HttpContext)
            .Where(a => a.UserId != userId)
            .ToList();

        _switcher.RemoveAccount(HttpContext, userId);

        if (userId == activeId)
        {
            if (remaining.Count > 0)
            {
                var next = remaining.OrderByDescending(a => a.AddedAt).First();
                return RedirectToAction("SwitchAccount", new { userId = next.UserId });
            }
            return RedirectToAction("Logout");
        }

        return RedirectToAction("Index", "Home");
    }

    [AllowAnonymous]
    [HttpGet]
    public async Task<IActionResult> Logout()
    {
        var callbackUrl = Url.Action("Index", "Home", values: null, protocol: Request.Scheme);

        // Clear the multi-account sidecar cookie
        Response.Cookies.Delete("Auth0AccountSwitcher");

        await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);

        await HttpContext.SignOutAsync(OpenIdConnectDefaults.AuthenticationScheme,
            new AuthenticationProperties { RedirectUri = callbackUrl });

        return new EmptyResult();
    }

    [AllowAnonymous]
    public IActionResult AccessDenied()
    {
        return View();
    }

    [Authorize]
    public IActionResult Claims()
    {
        return View();
    }

    [Authorize]
    public async Task<IActionResult> Tokens()
    {
        var idToken = await HttpContext.GetTokenAsync("id_token");
        var accessToken = await HttpContext.GetTokenAsync("access_token");

        ViewData["IdToken"] = idToken;
        ViewData["AccessToken"] = accessToken;

        return View();
    }
}
