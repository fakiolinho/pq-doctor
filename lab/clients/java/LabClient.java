import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.KeyStore;
import java.security.cert.*;
import java.util.*;
import javax.net.ssl.*;

public class LabClient {
    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: LabClient <host:port> <sni> <root.pem>");
            System.exit(2);
        }
        String[] hp = args[0].split(":");
        String host = hp[0];
        int port = Integer.parseInt(hp[1]);
        String sni = args[1];
        String rootFile = args[2];

        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
        ks.load(null, null);
        int i = 0;
        try (InputStream in = Files.newInputStream(Path.of(rootFile))) {
            for (Certificate c : cf.generateCertificates(in)) {
                ks.setCertificateEntry("root" + (i++), c);
            }
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ks);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(null, tmf.getTrustManagers(), null);

        try (SSLSocket sock = (SSLSocket) ctx.getSocketFactory().createSocket()) {
            sock.connect(new InetSocketAddress(host, port), 5000);
            sock.setSoTimeout(5000);
            SSLParameters p = sock.getSSLParameters();
            p.setServerNames(Collections.singletonList(new SNIHostName(sni)));
            p.setApplicationProtocols(new String[]{"http/1.1"});
            p.setProtocols(new String[]{"TLSv1.3"});
            sock.setSSLParameters(p);
            sock.startHandshake();
            SSLSession s = sock.getSession();
            System.out.println("version=" + s.getProtocol() + " cipher=" + s.getCipherSuite());
            OutputStream out = sock.getOutputStream();
            out.write(("GET /hello.json HTTP/1.1\r\nHost: " + sni + "\r\nConnection: close\r\n\r\n").getBytes("UTF-8"));
            out.flush();
            BufferedReader r = new BufferedReader(new InputStreamReader(sock.getInputStream(), "UTF-8"));
            String line;
            while ((line = r.readLine()) != null) {
                System.out.println(line);
            }
        } catch (Exception e) {
            String message = String.valueOf(e.getMessage());
            Throwable c = e.getCause();
            while (message.indexOf("handshake_failure") < 0 && c != null) {
                message += " " + String.valueOf(c.getMessage());
                c = c.getCause();
            }
            String alert = message.indexOf("handshake_failure") >= 0 ? "handshake_failure" : "unknown";
            String check = "handshake";
            if (sni.startsWith("mldsa")) check = "A2";
            else if (sni.startsWith("mixed")) check = "A3";
            else if (sni.startsWith("pq-only")) check = "K2";
            System.out.println(check + "=fail alert=" + alert + " (40)");
            System.err.println("ERROR " + e.getClass().getName() + ": " + e.getMessage());
            System.exit(1);
        }
    }
}
