namespace CryptoFixture;

using System;

/// <summary>
/// The request handler of the fixture: Program.cs routes POST /upload
/// here. It records the upload's owner by the password hash the hasher
/// makes and forwards the upload over the insecure client, so the SHA-1
/// use in Hashing.cs and the client in TlsClient.cs are reachable from a
/// request handler, which is the reach class the labels record.
/// </summary>
public static class UploadHandler
{
    public static string Handle(string owner, string password)
    {
        var token = PasswordHasher.Hash(password);
        using var client = TlsClient.InsecureClient();
        return string.Concat(DateTime.UtcNow.ToString("o"), " ", owner, " ", token);
    }
}
