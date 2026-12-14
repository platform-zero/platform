using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using MediaBrowser.Controller;
using MediaBrowser.Controller.Library;
using MediaBrowser.Controller.Plugins;
using MediaBrowser.Model.Configuration;
using MediaBrowser.Model.Entities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace P0.Media.Sso;

// Fixed commissioning hook, not a route. No new application administrator,
// password or session is handed to either playback client.
public sealed class MediaCaseServices : IPluginServiceRegistrator
{
    public void RegisterServices(IServiceCollection services, IServerApplicationHost host)
    {
        if (Roster.FullProfile())
        {
            services.AddHostedService<MediaCaseCommissioning>();
            services.AddHostedService<MediaCaseIndex>();
        }
    }
}

internal sealed class MediaCaseCommissioning(IUserManager users, ILibraryManager libraries) : IHostedService
{
    public Task StartAsync(CancellationToken stop) => Roster.ProvisionFull(users, () => CreateFolders(stop));
    public Task StopAsync(CancellationToken stop) => Task.CompletedTask;

    private async Task<Dictionary<string, Guid>> CreateFolders(CancellationToken stop)
    {
        if (libraries.GetVirtualFolders().Count != 0)
            throw new InvalidOperationException("Existing media library retained");
        var cases = new[] { ("web", "Web screening"), ("phone", "Phone screening") };
        foreach (var (cast, _) in cases)
        {
            var directory = $"/media/{cast}-clips";
            var clip = new FileInfo(Path.Combine(directory, "Field Clock.mp4"));
            if (!Directory.Exists(directory) || new DirectoryInfo(directory).LinkTarget is not null ||
                !clip.Exists || clip.LinkTarget is not null || clip.Length == 0 || Directory.GetFileSystemEntries(directory).Length != 1)
                throw new InvalidOperationException("Missing fixed synthetic media baseline");
        }
        foreach (var (cast, name) in cases)
        {
            stop.ThrowIfCancellationRequested();
            await libraries.AddVirtualFolder(name, CollectionTypeOptions.homevideos, new LibraryOptions
            {
                PathInfos = [new MediaPathInfo($"/media/{cast}-clips")],
                EnableRealtimeMonitor = false,
                TypeOptions = [new TypeOptions { Type = "Video", MetadataFetchers = [], ImageFetchers = [] }]
            }, refreshLibrary: false).ConfigureAwait(false);
        }
        var folders = libraries.GetVirtualFolders();
        if (folders.Count != cases.Length) throw new InvalidOperationException("Incorrect media folder count");
        var result = new Dictionary<string, Guid>(StringComparer.Ordinal);
        foreach (var (cast, name) in cases)
        {
            var entry = folders.Single(f => f.Name == name);
            if (entry.Locations.Length != 1 || entry.Locations[0] != $"/media/{cast}-clips")
                throw new InvalidOperationException("Foreign media library location");
            if (!Guid.TryParse(entry.ItemId, out var id) || id == Guid.Empty)
                throw new InvalidOperationException("Invalid commissioned folder ID");
            result.Add(cast + "-viewer", id);
        }
        return result;
    }
}

// The host starts IHostedService instances before it registers native scheduled
// tasks and initializes FFmpeg. Queue the initial scan only after that boundary.
internal sealed class MediaCaseIndex(IServerApplicationHost host, ILibraryManager libraries) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var ready = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        ready.CancelAfter(TimeSpan.FromSeconds(90));
        while (!host.CoreStartupHasCompleted)
            await Task.Delay(250, ready.Token).ConfigureAwait(false);
        await libraries.ValidateMediaLibrary(new Progress<double>(), stoppingToken).ConfigureAwait(false);
    }
}
