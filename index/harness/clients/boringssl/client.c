/* One HTTPS GET using BoringSSL's TLS client and the test CA. */
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    const char *url = argc > 1 ? argv[1] : "https://subject:8443/cdn-cgi/trace";
    const char *p = strstr(url, "https://");
    p = p ? p + 8 : url;
    char host[256] = {0}, port[16] = "443", path[256] = "/cdn-cgi/trace";
    const char *slash = strchr(p, '/');
    size_t hostlen = slash ? (size_t)(slash - p) : strlen(p);
    if (hostlen >= sizeof(host)) return 2;
    memcpy(host, p, hostlen);
    char *colon = strchr(host, ':');
    if (colon) { *colon = 0; snprintf(port, sizeof(port), "%s", colon + 1); }
    if (slash) snprintf(path, sizeof(path), "%s", slash);
    const char *ca = getenv("PQ_INDEX_CA");
    if (!ca) ca = "/harness/tls/tls.crt";
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) { fprintf(stderr, "ctx failed\n"); return 1; }
    if (SSL_CTX_load_verify_locations(ctx, ca, NULL) != 1) { fprintf(stderr, "CA load failed\n"); return 1; }
    const char *client_cert = getenv("PQ_CLIENT_CERT");
    const char *client_key = getenv("PQ_CLIENT_KEY");
    if (client_cert && client_key) {
        if (SSL_CTX_use_certificate_chain_file(ctx, client_cert) != 1) {
            fprintf(stderr, "client certificate load failed\n");
            ERR_print_errors_fp(stderr);
            return 1;
        }
        if (SSL_CTX_use_PrivateKey_file(ctx, client_key, SSL_FILETYPE_PEM) != 1) {
            fprintf(stderr, "client private key load failed\n");
            ERR_print_errors_fp(stderr);
            return 1;
        }
        if (SSL_CTX_check_private_key(ctx) != 1) {
            fprintf(stderr, "client private key does not match certificate\n");
            ERR_print_errors_fp(stderr);
            return 1;
        }
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL *ssl = SSL_new(ctx);
    if (!ssl) { fprintf(stderr, "ssl failed\n"); return 1; }
    SSL_set_tlsext_host_name(ssl, host);
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0) { fprintf(stderr, "resolve failed\n"); return 1; }
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0 || connect(fd, res->ai_addr, res->ai_addrlen) != 0) { fprintf(stderr, "connect failed\n"); return 1; }
    freeaddrinfo(res);
    SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) != 1) { fprintf(stderr, "handshake failed\n"); return 1; }
    char req[1024];
    int n = snprintf(req, sizeof(req), "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, host);
    if (SSL_write(ssl, req, n) != n) { fprintf(stderr, "write failed\n"); return 1; }
    char buf[4096];
    int found = 0;
    while ((n = SSL_read(ssl, buf, sizeof(buf) - 1)) > 0) {
        buf[n] = 0;
        if (strstr(buf, "kex=")) found = 1;
    }
    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(fd);
    if (!found) { fprintf(stderr, "unexpected response without kex\n"); return 1; }
    return 0;
}
