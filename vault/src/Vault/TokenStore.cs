using System.Collections.Concurrent;
using System.Text.Json;

namespace AisPoc.Vault;

/// <summary>What a store holds, for the "what is held where" view: counts and times, never a token.</summary>
internal sealed record StoreSummary(int EncryptedRecords, long FileBytes, DateTimeOffset? FileChangedAt, int LiveAppTokensInMemory, DateTimeOffset? NewestAppTokenExpires);

/// <summary>A cached app token, kept in memory only and never past its own expiry.</summary>
internal sealed record CachedAppToken(string AccessToken, DateTimeOffset ExpiresAt);

/// <summary>One stored record for the admin view: who it is for, and facts about its token. Never the token.</summary>
internal sealed record RecordView(string Issuer, string Sub, string Kind, string StoredSha256, int StoredLength, DateTimeOffset StoredAt, string? AppTokenSha256, DateTimeOffset? AppTokenExpires);

/// <summary>
/// Simple storage for IdP refresh tokens: one encrypted JSON file, written atomically (temp file, then rename),
/// so a crash never leaves a half-written file. Each record is encrypted on its own, with its key as associated data.
/// Records are filed under the user's IdP issuer and subject.
/// App tokens and ID tokens are short-lived and cached in memory only, never on disk: losing them on a restart costs one refresh.
/// </summary>
internal sealed class TokenStore
{
    private readonly SecretProtector protector;
    private readonly string path;
    private readonly object fileLock = new();
    private readonly Dictionary<string, string> records;
    private readonly ConcurrentDictionary<string, SemaphoreSlim> userLocks = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, CachedAppToken> appTokens = new(StringComparer.Ordinal);
    // The file names each record only by a hash of its key. This process remembers which keys it wrote, so the admin view can name
    // them; after a restart the encrypted records are still there but unnamed until they are written again.
    private readonly ConcurrentDictionary<string, (string Issuer, string Sub, string Sha, int Length, DateTimeOffset At)> written = new(StringComparer.Ordinal);

    public TokenStore(SecretProtector protector, VaultOptions options)
    {
        this.protector = protector;
        path = options.StorePath;
        records = Load();
    }

    /// <summary>The identity of a record. Also the associated data that binds a ciphertext to its record.</summary>
    public static string UserKey(string issuer, string sub) => $"{issuer}\n{sub}";

    /// <summary>What goes in the file instead of the identity, so a stolen file does not list who the users are.</summary>
    private static string FileKey(string issuer, string sub) =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(UserKey(issuer, sub))));

    public bool Has(string issuer, string sub)
    {
        lock (fileLock)
        {
            Reload();
            return records.ContainsKey(FileKey(issuer, sub));
        }
    }

    public string? GetRefreshToken(string issuer, string sub)
    {
        var key = UserKey(issuer, sub);
        string encoded;
        lock (fileLock)
        {
            // Another process may have rotated it (single-flight across replicas): read the file, not only this process's copy.
            Reload();
            if (!records.TryGetValue(FileKey(issuer, sub), out var value))
            {
                return null;
            }

            encoded = value;
        }

        return protector.Unprotect(Convert.FromBase64String(encoded), key);
    }

    /// <summary>Saves (or replaces) a user's refresh token. Returns only after the file is on disk.</summary>
    public void PutRefreshToken(string issuer, string sub, string refreshToken)
    {
        var key = UserKey(issuer, sub);
        var encoded = Convert.ToBase64String(protector.Protect(refreshToken, key));
        lock (fileLock)
        {
            Reload();
            records[FileKey(issuer, sub)] = encoded;
            Persist();
        }

        written[FileKey(issuer, sub)] = (issuer, sub, Hash(refreshToken), refreshToken.Length, DateTimeOffset.UtcNow);
    }

    private static string Hash(string v) => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(v))).ToLowerInvariant()[..16];

    /// <summary>The records this process can name, plus a count of those it cannot (written before a restart). No token value.</summary>
    public (IReadOnlyList<RecordView> Named, int Unnamed) List()
    {
        HashSet<string> present;
        lock (fileLock)
        {
            Reload();
            present = records.Keys.ToHashSet(StringComparer.Ordinal);
        }

        var named = new List<RecordView>();
        foreach (var (fileKey, w) in written)
        {
            if (!present.Contains(fileKey)) { written.TryRemove(fileKey, out _); continue; }
            var prefix = UserKey(w.Issuer, w.Sub) + "\n";
            var app = appTokens.Where(kv => kv.Key.StartsWith(prefix, StringComparison.Ordinal) && kv.Value.ExpiresAt > DateTimeOffset.UtcNow).Select(kv => kv.Value).OrderByDescending(t => t.ExpiresAt).FirstOrDefault();
            named.Add(new RecordView(w.Issuer, w.Sub, w.Sub.StartsWith("vendor|", StringComparison.Ordinal) ? "vendor" : "idp", w.Sha, w.Length, w.At, app is null ? null : Hash(app.AccessToken), app?.ExpiresAt));
        }

        return (named.OrderBy(r => r.StoredAt).ToList(), present.Count - named.Count);
    }

    /// <summary>
    /// LOCAL DEV ONLY, for the admin portal's Reveal button: the actual values held for one record (the stored refresh token, the cached
    /// access tokens, the ID token). Everything else in this class keeps values inside; this is the one door, behind the ingest token.
    /// </summary>
    public object? Reveal(string issuer, string sub)
    {
        var stored = GetRefreshToken(issuer, sub);
        if (stored is null)
        {
            return null;
        }

        var now = DateTimeOffset.UtcNow;
        var prefix = UserKey(issuer, sub) + "\n";
        var access = appTokens.Where(kv => kv.Key.StartsWith(prefix, StringComparison.Ordinal))
            .Select(kv => new { server = kv.Key[prefix.Length..], token = kv.Value.AccessToken, expires = kv.Value.ExpiresAt, live = kv.Value.ExpiresAt > now }).ToList();
        return new { stored_token = stored, access_tokens = access };
    }

    /// <summary>What this store holds, without a secret in it: how many encrypted records, the file's size and age, and the cached tokens' expiry.</summary>
    public StoreSummary Summary()
    {
        int count;
        lock (fileLock)
        {
            Reload();
            count = records.Count;
        }

        var info = File.Exists(path) ? new FileInfo(path) : null;
        var now = DateTimeOffset.UtcNow;
        return new StoreSummary(count, info?.Length ?? 0, info is null ? null : new DateTimeOffset(info.LastWriteTimeUtc, TimeSpan.Zero),
            appTokens.Values.Count(t => t.ExpiresAt > now),
            appTokens.Values.Where(t => t.ExpiresAt > now).Select(t => t.ExpiresAt).DefaultIfEmpty().Max());
    }

    /// <summary>Forgets every record and every cached token (a clean start for the demo). The file is left empty, not removed.</summary>
    public void Clear()
    {
        lock (fileLock)
        {
            records.Clear();
            Persist();
        }

        written.Clear();
        appTokens.Clear();
    }

    public void Delete(string issuer, string sub)
    {
        var key = UserKey(issuer, sub);
        lock (fileLock)
        {
            if (records.Remove(FileKey(issuer, sub)))
            {
                Persist();
            }
        }

        written.TryRemove(FileKey(issuer, sub), out _);

        foreach (var cacheKey in appTokens.Keys.Where(k => k.StartsWith(key + "\n", StringComparison.Ordinal)))
        {
            appTokens.TryRemove(cacheKey, out _);
        }
    }

    /// <summary>
    /// One refresh at a time per user, across every Token Module process that shares this store.
    /// In-process: a semaphore. Across processes: a lease file per user created exclusively (O_EXCL), with a life of 30 seconds so a
    /// crashed holder cannot lock the user out. A waiter re-reads the stored refresh token after it gets the lease, so it sees a
    /// token another process just rotated, and never presents a spent one.
    /// </summary>
    public async Task<IDisposable> LockUserAsync(string issuer, string sub, CancellationToken ct)
    {
        var gate = userLocks.GetOrAdd(UserKey(issuer, sub), _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(ct).ConfigureAwait(false);
        var lease = $"{path}.lease-{FileKey(issuer, sub)[..16]}";
        // The store's folder may not exist yet (nothing written so far): the lease needs it.
        if (Path.GetDirectoryName(Path.GetFullPath(path)) is { } dir)
        {
            Directory.CreateDirectory(dir);
        }

        var deadline = DateTime.UtcNow.AddSeconds(35);
        while (true)
        {
            try
            {
                using (new FileStream(lease, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                }

                LeasesTaken++;
                return new Releaser(gate, lease);
            }
            catch (IOException) when (DateTime.UtcNow < deadline)
            {
                // Held by another process. A lease older than 30 seconds belongs to a holder that died: take it over.
                if (File.Exists(lease) && DateTime.UtcNow - File.GetLastWriteTimeUtc(lease) > TimeSpan.FromSeconds(30))
                {
                    File.Delete(lease);
                    continue;
                }

                LeaseWaits++;
                await Task.Delay(50, ct).ConfigureAwait(false);
            }
        }
    }

    /// <summary>For the proof: how often this process took a lease, and how often it had to wait for another holder.</summary>
    public static int LeasesTaken { get; private set; }

    public static int LeaseWaits { get; private set; }

    public CachedAppToken? GetAppToken(string issuer, string sub, string serverId) =>
        appTokens.TryGetValue(AppKey(issuer, sub, serverId), out var token) ? token : null;

    public void PutAppToken(string issuer, string sub, string serverId, CachedAppToken token) =>
        appTokens[AppKey(issuer, sub, serverId)] = token;

    private static string AppKey(string issuer, string sub, string serverId) => $"{UserKey(issuer, sub)}\n{serverId}";

    private void Reload()
    {
        var fresh = Load();
        records.Clear();
        foreach (var (k, v) in fresh)
        {
            records[k] = v;
        }
    }

    private Dictionary<string, string> Load()
    {
        if (!File.Exists(path))
        {
            return new Dictionary<string, string>(StringComparer.Ordinal);
        }

        var json = File.ReadAllText(path);
        return JsonSerializer.Deserialize<Dictionary<string, string>>(json) ?? new Dictionary<string, string>(StringComparer.Ordinal);
    }

    private void Persist()
    {
        var directory = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var temp = $"{path}.{Environment.ProcessId}.tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(records));
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        File.Move(temp, path, overwrite: true);
    }

    private sealed class Releaser(SemaphoreSlim gate, string lease) : IDisposable
    {
        private int released;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref released, 1) == 0)
            {
                try
                {
                    File.Delete(lease);
                }
                catch (IOException)
                {
                    // The lease expires by itself.
                }

                gate.Release();
            }
        }
    }
}
