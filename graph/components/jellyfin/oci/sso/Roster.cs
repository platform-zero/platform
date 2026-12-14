using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Data;
using Jellyfin.Database.Implementations.Enums;
using MediaBrowser.Controller.Library;

namespace P0.Media.Sso;

// Only the commissioned owner can initialize an empty site's explicit roster.
// After initialization never create, relink or restore authority on sign-in.
internal static class Roster
{
    private const string Subjects = "/run/secrets/jellyfin-oidc-subjects.json";
    private const string Links = "/config/config/p0-media-links.json";
    private static readonly SemaphoreSlim Init = new(1);
    private static readonly JsonSerializerOptions Strict = new() { AllowDuplicateProperties = false };
    private static readonly HashSet<string> FullRoles = ["owner", "web-viewer", "web-visitor", "phone-viewer", "phone-visitor"];
    internal const string Profile = "/run/secrets/jellyfin-full-case-profile";

    private static Dictionary<string, Guid> ReadRoster(bool full)
    {
        using var source = File.OpenRead(Subjects);
        if (source.Length > 4096) throw new InvalidOperationException("Media roster exceeds the fixed bound");
        var roles = JsonSerializer.Deserialize<Dictionary<string, Guid>>(source, Strict);
        if (roles is null || !roles.ContainsKey("owner") || roles.Any(p => p.Value == Guid.Empty)
            || roles.Values.Distinct().Count() != roles.Count
            || (full ? !FullRoles.SetEquals(roles.Keys) : roles.Count is not (1 or 3)
                || roles.Any(p => p.Key is not ("owner" or "viewer" or "visitor"))))
            throw new InvalidOperationException("Invalid dedicated media roster");
        return roles;
    }

    internal static bool FullProfile()
    {
        if (!File.Exists(Profile)) return false;
        using var file = File.OpenRead(Profile);
        if (file.Length != 16) throw new InvalidOperationException("Invalid media case profile");
        using var text = new StreamReader(file);
        if (text.ReadToEnd() != "media-full-v1.0\n") throw new InvalidOperationException("Invalid media case profile");
        return true;
    }

    // Not an HTTP handler. Only startup can commission the independently
    // scoped libraries and members, never a subject asking for Quick Connect.
    internal static async Task ProvisionFull(IUserManager users, Func<Task<Dictionary<string, Guid>>> libraries)
    {
        if (!FullProfile()) throw new InvalidOperationException("Missing media case profile");
        var roles = ReadRoster(full: true);
        await Init.WaitAsync().ConfigureAwait(false);
        try
        {
            if (File.Exists(Links)) return; // Preserve every original link and library on restart.
            await Bootstrap(users, roles, libraries).ConfigureAwait(false);
        }
        finally { Init.Release(); }
    }
    internal static async Task<Guid?> Resolve(IUserManager users, Guid actor, bool firstUse)
    {
        try
        {
            var full = FullProfile();
            var roles = ReadRoster(full);
            var owner = roles["owner"];
            if (!roles.ContainsValue(actor)) return null;
            if (!full && !File.Exists(Links) && actor == owner && firstUse)
            {
                await Init.WaitAsync().ConfigureAwait(false);
                try
                {
                    if (!File.Exists(Links)) await Bootstrap(users, roles).ConfigureAwait(false);
                }
                finally { Init.Release(); }
            }
            using var bound = File.OpenRead(Links);
            if (bound.Length > 4096) return null;
            var links = JsonSerializer.Deserialize<Dictionary<Guid, Guid>>(bound, Strict);
            if (links is null || !links.Keys.ToHashSet().SetEquals(roles.Values)
                || links.Values.Distinct().Count() != links.Count || !links.TryGetValue(actor, out var id)
                || id == Guid.Empty || users.GetUserById(id) is not { } user || user.HasPermission(PermissionKind.IsDisabled)
                || user.HasPermission(PermissionKind.IsAdministrator) != (actor == owner)) return null;
            return id;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException or FormatException or InvalidOperationException)
        { return null; }
    }

    private static async Task Bootstrap(IUserManager users, Dictionary<string, Guid> roles,
        Func<Task<Dictionary<string, Guid>>>? libraries = null)
    {
        var previous = users.GetUsers().ToArray();
        if (previous.Length > 1 || previous.Any(u => u.Username.StartsWith("p0-media-", StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException("Refusing media initialization on an existing roster");
        // A failed initializer stays closed, including after an unexpected process exit.
        var pending = Links + ".initializing";
        await using var file = new FileStream(pending, FileMode.CreateNew, FileAccess.Write, FileShare.None,
            4096, FileOptions.Asynchronous);
        var folders = libraries is null ? new Dictionary<string, Guid>() : await libraries().ConfigureAwait(false);
        if (libraries is not null && (!folders.Keys.ToHashSet().SetEquals(new[] { "web-viewer", "phone-viewer" })
            || folders.Values.Distinct().Count() != 2 || folders.Values.Any(id => id == Guid.Empty)))
            throw new InvalidOperationException("Missing isolated media folders");
        var links = new Dictionary<Guid, Guid>();
        foreach (var (role, sub) in roles.OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            var user = await users.CreateUserAsync("p0-media-" + role).ConfigureAwait(false);
            await users.ChangePassword(user.Id, Issuer.RandomHandle()).ConfigureAwait(false);
            var policy = users.GetUserDto(user).Policy!;
            policy.IsAdministrator = role == "owner";
            policy.EnableAllFolders = role == "owner";
            policy.EnabledFolders = folders.TryGetValue(role, out var folder) ? [folder] : [];
            policy.EnableContentDeletion = false;
            policy.EnableLiveTvAccess = false;
            policy.EnableLiveTvManagement = false;
            await users.UpdatePolicyAsync(user.Id, policy).ConfigureAwait(false);
            links.Add(sub, user.Id);
        }
        foreach (var old in previous)
        {
            var policy = users.GetUserDto(old).Policy!;
            policy.IsDisabled = true;
            policy.IsAdministrator = false;
            await users.UpdatePolicyAsync(old.Id, policy).ConfigureAwait(false);
            await users.ChangePassword(old.Id, Issuer.RandomHandle()).ConfigureAwait(false);
        }
        await JsonSerializer.SerializeAsync(file, links).ConfigureAwait(false);
        await file.FlushAsync().ConfigureAwait(false);
        file.Flush(flushToDisk: true);
        File.Move(pending, Links, overwrite: false);
    }
}
