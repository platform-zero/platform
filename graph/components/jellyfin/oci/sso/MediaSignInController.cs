using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;
using Duende.IdentityModel.Client;
using Duende.IdentityModel.OidcClient;
using MediaBrowser.Common.Extensions;
using MediaBrowser.Common.Plugins;
using MediaBrowser.Controller.Library;
using MediaBrowser.Controller.QuickConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace P0.Media.Sso;

public sealed class MediaOidcPlugin : BasePlugin
{
    public MediaOidcPlugin()
    {
        var assembly = typeof(MediaOidcPlugin).Assembly;
        SetAttributes(assembly.Location, Path.GetDirectoryName(assembly.Location)!, assembly.GetName().Version!);
    }

    public override string Name => "P0 Media OIDC";
    public override Guid Id => new("91eff829-1239-4f33-8722-126b393e4da4");
}

// Authorize the client's own Jellyfin Quick Connect request, not a token or browser
// storage injection. The endpoint uses the same slot/expiry mechanism as Jellyfin's
// signed-in Quick Connect page. The trust binding is explicit, with no role writes.
[AllowAnonymous]
[ApiController]
[Route("p0/media")]
[ResponseCache(Location = ResponseCacheLocation.None, NoStore = true)]
public sealed class MediaSignInController(IQuickConnect quickConnect, IUserManager users) : ControllerBase
{
    private const string Cookie = "__Host-p0-media-flow";
    private static readonly TimeSpan Ttl = TimeSpan.FromMinutes(4);
    private static readonly object Gate = new();
    private static readonly SemaphoreSlim PrepareSlots = new(8);
    private static readonly Dictionary<string, Intent> Intents = new(StringComparer.Ordinal);
    private static readonly Dictionary<string, Flow> Flows = new(StringComparer.Ordinal);
    private static readonly Dictionary<string, Approval> Approvals = new(StringComparer.Ordinal);
    private const int Capacity = 128;

    private abstract record Pending(DateTimeOffset Deadline, string Handle);
    private sealed record Intent(DateTimeOffset Deadline, string Handle) : Pending(Deadline, Handle);
    private sealed record Flow(DateTimeOffset Deadline, string Handle, Issuer.Session Session, AuthorizeState State,
        string Code) : Pending(Deadline, Handle);
    private sealed record Approval(DateTimeOffset Deadline, string Handle, Guid Subject, Guid User, string Code)
        : Pending(Deadline, Handle);

    private static bool Put<T>(Dictionary<string, T> store, string key, T pending) where T : Pending
    {
        lock (Gate)
        {
            var now = DateTimeOffset.UtcNow;
            foreach (var k in store.Where(p => p.Value.Deadline <= now).Select(p => p.Key).ToArray())
            {
                if (store.Remove(k, out var expired) && expired is Flow old) old.Session.Dispose();
            }
            return store.Count < Capacity && store.TryAdd(key, pending);
        }
    }

    private static T? Take<T>(Dictionary<string, T> store, string key, string handle) where T : Pending
    {
        lock (Gate)
        {
            if (!store.TryGetValue(key, out var entry) || entry.Handle != handle) return null;
            store.Remove(key);
            if (entry.Deadline > DateTimeOffset.UtcNow) return entry;
            if (entry is Flow expired) expired.Session.Dispose();
            return null;
        }
    }

    private static bool Handle(string? s) => s is { Length: 43 } && s.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-');
    private static bool DeviceCode(string? s) => s is { Length: 6 } && s.All(char.IsAsciiDigit);
    private string? BrowserHandle => Request.Cookies[Cookie];
    private bool LocalForm => Request.Headers.Origin.Count == 1 && Request.Headers.Origin[0] == Issuer.Origin;
    private static CookieOptions Options() => new()
    {
        Path = "/", HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax, MaxAge = Ttl,
    };

    private IActionResult Page(string body)
    {
        Response.Headers.ContentSecurityPolicy = "default-src 'none'; form-action 'self' " + Issuer.Protocol + "auth; base-uri 'none'; frame-ancestors 'none'";
        Response.Headers["Referrer-Policy"] = "same-origin";
        Response.Headers.XContentTypeOptions = "nosniff";
        return Content("<!doctype html><html lang=en><meta charset=utf-8><title>Media site sign-in</title>"
            + "<main><h1>Media site sign-in</h1>" + body + "</main></html>", "text/html; charset=utf-8");
    }

    [HttpGet("login")]
    public IActionResult Login()
    {
        var handle = Issuer.RandomHandle();
        if (!Put(Intents, handle, new(DateTimeOffset.UtcNow + Ttl, handle))) return StatusCode(429);
        Response.Cookies.Append(Cookie, handle, Options());
        return Page("<p>Open Quick Connect in your Jellyfin client. Enter only the code shown on your own device.</p>"
            + "<form method=post action=/p0/media/login><label for=device-code>Quick Connect code</label> "
            + "<input id=device-code name=deviceCode inputmode=numeric pattern=[0-9]{6} maxlength=6 required autocomplete=off> "
            + "<button>Continue to site sign-in</button></form>");
    }

    [HttpPost("login")]
    [Consumes("application/x-www-form-urlencoded")]
    [RequestSizeLimit(512)]
    public async Task<IActionResult> Start([FromForm] string deviceCode)
    {
        var handle = BrowserHandle;
        if (!LocalForm || !Handle(handle) || !DeviceCode(deviceCode) || Take(Intents, handle!, handle!) is null)
            return StatusCode(403);
        if (!PrepareSlots.Wait(0)) return StatusCode(429);
        Issuer.Session? session = null;
        try
        {
            var secret = System.IO.File.ReadAllText("/run/secrets/jellyfin-oidc-secret").Trim();
            session = await Issuer.Create(secret, System.IO.File.ReadAllText("/run/secrets/identity-ca.pem"), HttpContext.RequestAborted).ConfigureAwait(false);
            var state = await session.Client.PrepareLoginAsync(new Parameters { { "nonce", session.Nonce } }, HttpContext.RequestAborted).ConfigureAwait(false);
            if (state.IsError) return StatusCode(502, "issuer-discovery");
            if (!Issuer.IsBound(session.Client.Options.ProviderInformation) || !Handle(state.State)
                || !Uri.TryCreate(state.StartUrl, UriKind.Absolute, out var destination)
                || destination.GetLeftPart(UriPartial.Path) != Issuer.Protocol + "auth") return StatusCode(502, "issuer-endpoint");
            if (!Put(Flows, state.State, new(DateTimeOffset.UtcNow + Ttl, handle!, session, state, deviceCode))) return StatusCode(429);
            session = null; // The pending flow owns the issuer transport after insertion.
            return Redirect(state.StartUrl);
        }
        catch (Issuer.IssuerTlsException e) { return StatusCode(502, "issuer-http-" + e.Category); }
        catch (HttpRequestException e) { return StatusCode(502, "issuer-http-" + e.HttpRequestError); }
        catch (Exception e) when (e is IOException or InvalidOperationException or TimeoutException or System.Security.Cryptography.CryptographicException)
        { return StatusCode(502, "issuer-configuration-" + e.GetType().Name); }
        finally { session?.Dispose(); PrepareSlots.Release(); }
    }

    [HttpGet("callback")]
    public async Task<IActionResult> Callback([FromQuery] string? state)
    {
        var handle = BrowserHandle;
        if (!Handle(handle) || !Handle(state) || Take(Flows, state!, handle!) is not Flow flow) return StatusCode(403);
        using var session = flow.Session;
        try
        {
            var reply = await session.Client.ProcessResponseAsync(Request.QueryString.Value, flow.State,
                cancellationToken: HttpContext.RequestAborted).ConfigureAwait(false);
            if (reply.IsError || Issuer.Subject(reply.User) is not Guid subject
                || await Roster.Resolve(users, subject, firstUse: true).ConfigureAwait(false) is not Guid id)
                return StatusCode(403);
            if (!Put(Approvals, handle!, new(flow.Deadline, handle!, subject, id, flow.Code))) return StatusCode(429);
            return Redirect("/p0/media/confirm");
        }
        catch (Exception e) when (e is HttpRequestException or InvalidOperationException or TimeoutException)
        { return StatusCode(403); }
    }

    [HttpGet("confirm")]
    public IActionResult Confirm()
    {
        var handle = BrowserHandle;
        lock (Gate)
        {
            if (!Handle(handle) || !Approvals.TryGetValue(handle!, out var approval)
                || approval.Deadline <= DateTimeOffset.UtcNow) return StatusCode(403);
            var user = users.GetUserById(approval.User);
            if (user is null) return StatusCode(403);
            return Page("<p>Authorize your pending Quick Connect request as <strong>"
                + System.Net.WebUtility.HtmlEncode(user.Username) + "</strong>?</p>"
                + "<form method=post action=/p0/media/confirm><button>Authorize this device</button></form>");
        }
    }

    [HttpPost("confirm")]
    [RequestSizeLimit(512)]
    public async Task<IActionResult> Approve()
    {
        var handle = BrowserHandle;
        if (!LocalForm || !Handle(handle) || Take(Approvals, handle!, handle!) is not Approval approval)
            return StatusCode(403);
        Response.Cookies.Delete(Cookie, Options());
        if (await Roster.Resolve(users, approval.Subject, firstUse: false).ConfigureAwait(false) != approval.User) return StatusCode(403);
        try
        {
            if (!await quickConnect.AuthorizeRequest(approval.User, approval.Code).ConfigureAwait(false)) return StatusCode(403);
            return Page("<p>Device authorized. Return to the Jellyfin client that showed the code.</p>");
        }
        catch (Exception e) when (e is ResourceNotFoundException or AuthenticationException or InvalidOperationException)
        { return StatusCode(403); }
    }
}
