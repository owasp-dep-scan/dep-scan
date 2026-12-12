namespace CryptoFixture;

using System;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// The password hasher of the fixture. It hashes passwords with SHA-1
/// and no salt, which is the misuse this file is labelled for.
/// </summary>
public static class PasswordHasher
{
    /// <summary>Reach: the upload handler calls this on every upload.</summary>
    public static string Hash(string password)
    {
        using var sha1 = SHA1.Create();
        var bytes = sha1.ComputeHash(Encoding.UTF8.GetBytes(password));
        return Convert.ToHexString(bytes);
    }
}
