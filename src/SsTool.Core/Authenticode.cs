using System.Collections.Concurrent;
using System.Security.Cryptography.X509Certificates;

namespace SsTool.Core;

public static class Authenticode
{
    static readonly ConcurrentDictionary<string, string?> Cache = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Publisher name from the file's embedded signature, null if unsigned/unreadable.
    /// shortcut: signature presence only (chain not validated; catalog-signed Windows files look unsigned), upgrade to WinVerifyTrust if validity matters.</summary>
    public static string? Signer(string path) => Cache.GetOrAdd(path, p =>
    {
        try { return new X509Certificate2(X509Certificate.CreateFromSignedFile(p)).GetNameInfo(X509NameType.SimpleName, false); }
        catch { return null; }
    });
}
