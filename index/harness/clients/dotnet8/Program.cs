// One HTTPS GET using .NET HttpClient and the test CA.
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

var url = args.Length > 0 ? args[0] : "https://subject:8443/cdn-cgi/trace";
var caPath = Environment.GetEnvironmentVariable("PQ_INDEX_CA") ?? "/harness/tls/tls.crt";
using var ca = X509Certificate2.CreateFromPem(File.ReadAllText(caPath));
using var handler = new HttpClientHandler();
var clientCertPath = Environment.GetEnvironmentVariable("PQ_CLIENT_CERT");
var clientKeyPath = Environment.GetEnvironmentVariable("PQ_CLIENT_KEY");
if (!string.IsNullOrEmpty(clientCertPath) && !string.IsNullOrEmpty(clientKeyPath))
{
    var clientCert = X509Certificate2.CreateFromPemFile(clientCertPath, clientKeyPath);
    try
    {
        clientCert = new X509Certificate2(clientCert.Export(X509ContentType.Pkcs12));
    }
    catch
    {
        // Keep the directly loaded certificate if PKCS#12 export is unavailable.
    }
    handler.ClientCertificates.Add(clientCert);
}
handler.ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
{
    if (cert is null) return false;
    using var leaf = new X509Certificate2(cert);
    using var chain = new X509Chain();
    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
    chain.ChainPolicy.CustomTrustStore.Add(ca);
    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
    return chain.Build(leaf);
};
using var client = new HttpClient(handler);
var body = await client.GetStringAsync(url);
if (!body.Split('\n').Any(line => line.StartsWith("kex=")))
{
    Console.Error.WriteLine("unexpected response without kex");
    return 1;
}
Console.Write(body);
return 0;
