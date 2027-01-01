// One HTTPS GET using the JDK's HttpClient and the test CA.
// Run directly with: java Request.java https://subject:8443/cdn-cgi/trace
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.Collection;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

public class Request {
    private static byte[] readPemDer(String path) throws Exception {
        String pem = Files.readString(Path.of(path));
        StringBuilder base64 = new StringBuilder();
        boolean inside = false;
        for (String line : pem.split("\\R")) {
            if (line.startsWith("-----BEGIN ")) {
                inside = true;
                continue;
            }
            if (line.startsWith("-----END ")) {
                inside = false;
                continue;
            }
            if (inside) base64.append(line.trim());
        }
        return Base64.getMimeDecoder().decode(base64.toString());
    }

    private static PrivateKey readPrivateKey(String path) throws Exception {
        byte[] der = readPemDer(path);
        String[] algorithms = {"ML-DSA", "ML-DSA-65", "ML-DSA-44", "ML-DSA-87", "EdDSA", "Ed25519", "EC", "RSA"};
        Exception last = null;
        for (String algorithm : algorithms) {
            try {
                return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(der));
            } catch (Exception exc) {
                last = exc;
            }
        }
        throw new RuntimeException("unsupported client private key", last);
    }

    public static void main(String[] args) throws Exception {
        String url = args.length > 0 ? args[0] : "https://subject:8443/cdn-cgi/trace";
        String caPath = System.getenv().getOrDefault("PQ_INDEX_CA", "/harness/tls/tls.crt");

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

        javax.net.ssl.KeyManager[] keyManagers = null;
        String clientCertPath = System.getenv("PQ_CLIENT_CERT");
        String clientKeyPath = System.getenv("PQ_CLIENT_KEY");
        if (clientCertPath != null && !clientCertPath.isEmpty()
                && clientKeyPath != null && !clientKeyPath.isEmpty()) {
            Collection<? extends Certificate> chain;
            try (InputStream in = Files.newInputStream(Path.of(clientCertPath))) {
                chain = factory.generateCertificates(in);
            }
            Certificate[] chainArray = chain.toArray(new Certificate[0]);
            PrivateKey privateKey = readPrivateKey(clientKeyPath);
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(null, null);
            char[] password = "changeit".toCharArray();
            keyStore.setKeyEntry("client", privateKey, password, chainArray);
            KeyManagerFactory keyFactory =
                    KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            keyFactory.init(keyStore, password);
            keyManagers = keyFactory.getKeyManagers();
        }

        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keyManagers, trust.getTrustManagers(), null);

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
