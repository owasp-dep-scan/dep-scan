namespace CryptoFixture;

using System;

/// <summary>
/// The request handler of the fixture: it records the upload's owner by
/// the password hash the hasher makes, so the SHA-1 use in Hashing.cs is
/// reachable from a request handler, which is the reach class the label
/// records.
/// </summary>
public static class UploadHandler
{
    public static string Handle(string owner, string password)
    {
        var token = PasswordHasher.Hash(password);
        return string.Concat(DateTime.UtcNow.ToString("o"), " ", owner, " ", token);
    }
}
