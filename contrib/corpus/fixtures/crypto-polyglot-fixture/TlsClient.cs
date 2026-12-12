namespace CryptoFixture;

using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

/// <summary>
/// The transport the fixture's client uses: it accepts every server
/// certificate, which is the misuse this file is labelled for.
/// </summary>
public static class TlsClient
{
    public static HttpClient InsecureClient()
    {
        var handler = new HttpClientHandler();
        handler.ServerCertificateCustomValidationCallback =
            (HttpRequestMessage _, X509Certificate2? _, X509Chain? _, SslPolicyErrors _) => true;
        return new HttpClient(handler);
    }
}
