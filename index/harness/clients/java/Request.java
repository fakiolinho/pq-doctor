// One HTTPS GET using the JDK's HttpClient and the test CA.
// Run directly with: java Request.java https://subject:8443/cdn-cgi/trace
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

public class Request {
    public static void main(String[] args) throws Exception {
        String url = args.length > 0 ? args[0] : "https://subject:8443/cdn-cgi/trace";
        String caPath = System.getenv().getOrDefault("PQ_INDEX_CA", "/pq-index/tls/tls.crt");

        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        Certificate cert;
        try (InputStream in = Files.newInputStream(Path.of(caPath))) {
            cert = factory.generateCertificate(in);
        }
        KeyStore store = KeyStore.getInstance(KeyStore.getDefaultType());
        store.load(null, null);
        store.setCertificateEntry("pq-index", cert);
        TrustManagerFactory trust =
                TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(store);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, trust.getTrustManagers(), null);

        HttpClient client = HttpClient.newBuilder().sslContext(context).build();
        HttpRequest request = HttpRequest.newBuilder(URI.create(url)).GET().build();
        HttpResponse<String> response =
                client.send(request, HttpResponse.BodyHandlers.ofString());
        boolean hasKex = response.body().lines().anyMatch(line -> line.startsWith("kex="));
        if (response.statusCode() != 200 || !hasKex) {
            System.err.println("unexpected response " + response.statusCode());
            System.exit(1);
        }
        System.out.print(response.body());
    }
}
