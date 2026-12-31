using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;

namespace CrioIce.Core;

/// <summary>How a look for newer threat data came out.</summary>
public enum UpdateOutcome
{
    /// <summary>A newer package was downloaded, verified and put in place.</summary>
    Installed,

    /// <summary>What is installed is the newest.</summary>
    UpToDate,

    /// <summary>Nothing has been published yet.</summary>
    NotPublished,

    /// <summary>A package was offered and refused: not CrioSoft's signature, damaged, too large or older.</summary>
    Refused,

    /// <summary>The download failed (no network, server error). Tried again at the next turn.</summary>
    Failed,
}

/// <summary>The outcome, and a sentence for the log.</summary>
public sealed record UpdateResult(UpdateOutcome Outcome, string Message);

/// <summary>
/// Fetches the newest threat-data package over HTTPS. The download is only a candidate: it is
/// put in place after its signature checks out against CrioSoft's key and its version is newer
/// than what is installed, so neither the server nor the network is trusted. Nothing about the
/// PC is sent: the request is a plain download of a public file.
/// </summary>
public sealed class ThreatDataUpdater(HttpClient http, ECDsa? publisherKey, Uri source)
{
    /// <summary>Where CrioSoft publishes the package: one release whose file is replaced with each new version.</summary>
    public const string DefaultUrl = "https://github.com/blackaivengo/CrioIce/releases/download/threat-data/threat-data.bin";

    /// <param name="file">Where the package is installed.</param>
    /// <param name="currentVersion">The version in use; 0 when none.</param>
    public async Task<UpdateResult> UpdateAsync(string file, long currentVersion, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(file);
        if (publisherKey is null)
        {
            return new UpdateResult(UpdateOutcome.Refused, "This build of CrioIce carries no threat-data key, so no package is accepted.");
        }

        if (source.Scheme != Uri.UriSchemeHttps)
        {
            return new UpdateResult(UpdateOutcome.Refused, "Threat data is only fetched over HTTPS.");
        }

        var tagFile = file + ".etag";
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, source);
            if (File.Exists(file) && File.Exists(tagFile)
                && EntityTagHeaderValue.TryParse(File.ReadAllText(tagFile).Trim(), out var known))
            {
                request.Headers.IfNoneMatch.Add(known);   // "only if it changed since I last fetched it"
            }

            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.NotModified)
            {
                return new UpdateResult(UpdateOutcome.UpToDate, "The threat data is up to date.");
            }

            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                return new UpdateResult(UpdateOutcome.NotPublished, "No threat data has been published yet.");
            }

            if (!response.IsSuccessStatusCode)
            {
                return new UpdateResult(UpdateOutcome.Failed, $"The threat-data server answered {(int)response.StatusCode}.");
            }

            if (response.Content.Headers.ContentLength > ThreatData.MaxPackageBytes)
            {
                return new UpdateResult(UpdateOutcome.Refused, "The published threat-data package is too large.");
            }

            var package = await ReadAsync(response, cancellationToken).ConfigureAwait(false);
            if (package is null)
            {
                return new UpdateResult(UpdateOutcome.Refused, "The published threat-data package is too large.");
            }

            ThreatData data;
            try
            {
                data = ThreatData.Load(package, publisherKey);
            }
            catch (InvalidDataException ex)
            {
                return new UpdateResult(UpdateOutcome.Refused, $"The downloaded package was refused: {ex.Message}");
            }

            var tag = response.Headers.ETag?.ToString();
            if (data.Info.Version < currentVersion)
            {
                return new UpdateResult(UpdateOutcome.Refused, $"The published package (version {data.Info.Version}) is older than the installed one (version {currentVersion}).");
            }

            if (data.Info.Version == currentVersion)
            {
                Remember(tagFile, tag);
                return new UpdateResult(UpdateOutcome.UpToDate, "The threat data is up to date.");
            }

            // Written beside the target and moved over it, so the service never reads half a file.
            var fresh = file + ".new";
            await File.WriteAllBytesAsync(fresh, package, cancellationToken).ConfigureAwait(false);
            File.Move(fresh, file, overwrite: true);
            Remember(tagFile, tag);
            return new UpdateResult(UpdateOutcome.Installed, $"Threat data version {data.Info.Version} was downloaded and installed.");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or UnauthorizedAccessException
            || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            return new UpdateResult(UpdateOutcome.Failed, $"The threat data could not be fetched: {ex.Message}");
        }
    }

    /// <summary>The body, or null when it is larger than any package may be (whatever the server claimed).</summary>
    private static async Task<byte[]?> ReadAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false))
        {
            using var memory = new MemoryStream();
            var buffer = new byte[81920];
            int read;
            while ((read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
            {
                if (memory.Length + read > ThreatData.MaxPackageBytes)
                {
                    return null;
                }

                memory.Write(buffer, 0, read);
            }

            return memory.ToArray();
        }
    }

    private static void Remember(string tagFile, string? tag)
    {
        try
        {
            if (string.IsNullOrEmpty(tag))
            {
                File.Delete(tagFile);
            }
            else
            {
                File.WriteAllText(tagFile, tag);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Without the note the next look downloads the file again: slower, still correct.
        }
    }
}
