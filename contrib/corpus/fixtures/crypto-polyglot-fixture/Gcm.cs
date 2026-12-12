namespace CryptoFixture;

using System.Security.Cryptography;

/// <summary>
/// The negative control of the .NET sources. The seal is AES-256-GCM
/// with a nonce drawn from the system's random source, exactly the way
/// the standard prescribes. No cryptographic finding may fire in this
/// file; a producer that reports one has confused a random nonce for a
/// fixed one, or a correct seal for a weak cipher.
/// </summary>
public static class ExportSealer
{
    public static byte[] Seal(byte[] key, byte[] plaintext)
    {
        using var aes = new AesGcm(key, AesGcm.TagByteSizes.MaxSize);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[AesGcm.TagByteSizes.MaxSize];
        aes.Encrypt(nonce, plaintext, ciphertext, tag);
        var sealed_ = new byte[nonce.Length + ciphertext.Length + tag.Length];
        nonce.CopyTo(sealed_, 0);
        ciphertext.CopyTo(sealed_, nonce.Length);
        tag.CopyTo(sealed_, nonce.Length + ciphertext.Length);
        return sealed_;
    }
}
