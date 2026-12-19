using System.Security.Cryptography;

namespace KexFixture;

public class KeyExchange
{
    // Derives a session key from the peer's public key.
    public static byte[] AgreeSessionKey(byte[] peerPublicKey)
    {
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        return ecdh.DeriveKeyMaterial(
            ECDiffieHellmanPublicKey.FromByteArray(peerPublicKey, ECCurve.NamedCurves.nistP256));
    }

    public static void Main()
    {
        var key = AgreeSessionKey(new byte[] { 0x03, 0x21, 0x00 });
        Console.WriteLine(key.Length);
    }
}
