/* One HTTPS GET using Mbed TLS and the harness test CA. */
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    const char *url = argc > 1 ? argv[1] : "https://subject:8443/cdn-cgi/trace";
    const char *p = strstr(url, "https://");
    p = p ? p + 8 : url;
    char host[256] = {0}, port[16] = "8443", path[256] = "/cdn-cgi/trace";
    const char *slash = strchr(p, '/');
    size_t hostlen = slash ? (size_t)(slash - p) : strlen(p);
    if (hostlen >= sizeof(host)) return 2;
    memcpy(host, p, hostlen);
    char *colon = strchr(host, ':');
    if (colon) { *colon = 0; snprintf(port, sizeof(port), "%s", colon + 1); }
    if (slash) snprintf(path, sizeof(path), "%s", slash);
    const char *ca = getenv("PQ_INDEX_CA");
    if (!ca) ca = "/harness/tls/tls.crt";

    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_x509_crt cacert;
    mbedtls_net_context server_fd;
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_x509_crt_init(&cacert);
    mbedtls_net_init(&server_fd);

    int ret = 1;
    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy,
                              (const unsigned char *)"pq-index", 8) != 0) goto done;
    if (mbedtls_x509_crt_parse_file(&cacert, ca) != 0) goto done;
    if (mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0) goto done;
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&conf, &cacert, NULL);
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
    if (mbedtls_ssl_setup(&ssl, &conf) != 0) goto done;
    if (mbedtls_ssl_set_hostname(&ssl, host) != 0) goto done;
    if (mbedtls_net_connect(&server_fd, host, port, MBEDTLS_NET_PROTO_TCP) != 0) goto done;
    mbedtls_ssl_set_bio(&ssl, &server_fd, mbedtls_net_send, mbedtls_net_recv, NULL);
    while ((ret = mbedtls_ssl_handshake(&ssl)) != 0) {
        if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
            fprintf(stderr, "mbedtls handshake failed: -0x%04x\n", -ret);
            goto done;
        }
    }
    char req[1024];
    int n = snprintf(req, sizeof(req), "GET %s HTTP/1.0\r\nHost: %s\r\n\r\n", path, host);
    if (mbedtls_ssl_write(&ssl, (const unsigned char *)req, (size_t)n) != n) goto done;
    unsigned char buf[4096];
    int found = 0;
    while ((n = mbedtls_ssl_read(&ssl, buf, sizeof(buf) - 1)) > 0) {
        buf[n] = 0;
        fwrite(buf, 1, (size_t)n, stdout);
        if (strstr((char *)buf, "kex=")) found = 1;
    }
    ret = found ? 0 : 1;
    (void)mbedtls_ssl_close_notify(&ssl);
done:
    mbedtls_net_free(&server_fd);
    mbedtls_x509_crt_free(&cacert);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    mbedtls_ssl_config_free(&conf);
    mbedtls_ssl_free(&ssl);
    return ret;
}
