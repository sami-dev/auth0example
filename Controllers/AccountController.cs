using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Auth0Example.Controllers;

public class AccountController : Controller
{
    public IActionResult Login(string returnUrl = "/")
    {
        var authenticationProperties = new AuthenticationProperties
        {
            RedirectUri = returnUrl
        };

        return Challenge(authenticationProperties, OpenIdConnectDefaults.AuthenticationScheme);
    }

    // Remove the authorization requirement so the logout endpoint can be
    // invoked even if the local cookie has already expired or the user is
    // otherwise unauthenticated.  The logout logic will clear the local
    // cookie and then redirect the browser to the identity provider's
    // logout endpoint (Auth0 in this sample) where the remote session is
    // terminated and finally bring the user back to the home page.
    [AllowAnonymous]
    [HttpGet]
    public async Task<IActionResult> Logout()
    {
        // build an absolute return URL so that the OpenID Connect event
        // handler can append it to the Auth0 logout request.  Url.Action
        // with a protocol parameter returns an absolute URI.
        var callbackUrl = Url.Action("Index", "Home", values: null, protocol: Request.Scheme);

        // first, sign out of the local cookie scheme so that the application
        // no longer considers the user authenticated.
        await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);

        // then sign out of the OpenID Connect scheme which triggers the
        // OnRedirectToIdentityProviderForSignOut event defined in
        // Program.cs.  Passing the callbackUrl ensures the user is returned
        // to the home page after the remote logout is complete.
        await HttpContext.SignOutAsync(OpenIdConnectDefaults.AuthenticationScheme,
            new AuthenticationProperties { RedirectUri = callbackUrl });

        // The SignOutAsync above will already issue redirects; returning an
        // empty result prevents MVC from trying to render a view.
        return new EmptyResult();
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
