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
    internal static async Task<Guid?> Resolve(IUserManager users, Guid actor, bool firstUse)
    {
        try
        {
            using var source = File.OpenRead(Subjects);
            if (source.Length > 4096) return null;
            var roles = JsonSerializer.Deserialize<Dictionary<string, Guid>>(source, Strict);
            if (roles is null || !roles.TryGetValue("owner", out var owner) || roles.Count is not (1 or 3)
                || roles.Any(p => p.Key is not ("owner" or "viewer" or "visitor") || p.Value == Guid.Empty)
                || roles.Values.Distinct().Count() != roles.Count || !roles.ContainsValue(actor)) return null;
            if (!File.Exists(Links) && actor == owner && firstUse)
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

    private static async Task Bootstrap(IUserManager users, Dictionary<string, Guid> roles)
    {
        var previous = users.GetUsers().ToArray();
        if (previous.Length > 1 || previous.Any(u => u.Username.StartsWith("p0-media-", StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException("Refusing media initialization on an existing roster");
        // A failed initializer stays closed, including after an unexpected process exit.
        var pending = Links + ".initializing";
        await using var file = new FileStream(pending, FileMode.CreateNew, FileAccess.Write, FileShare.None,
            4096, FileOptions.Asynchronous);
        var links = new Dictionary<Guid, Guid>();
        foreach (var (role, sub) in roles.OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            var user = await users.CreateUserAsync("p0-media-" + role).ConfigureAwait(false);
            await users.ChangePassword(user.Id, Issuer.RandomHandle()).ConfigureAwait(false);
            var policy = users.GetUserDto(user).Policy!;
            policy.IsAdministrator = role == "owner";
            policy.EnableAllFolders = role == "owner";
            policy.EnabledFolders = [];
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
