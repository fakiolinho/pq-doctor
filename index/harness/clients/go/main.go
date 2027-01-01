// One HTTPS GET using Go's standard library and the test CA.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

func main() {
	url := "https://subject:8443/cdn-cgi/trace"
	if len(os.Args) > 1 {
		url = os.Args[1]
	}
	caPath := os.Getenv("PQ_INDEX_CA")
	if caPath == "" {
		caPath = "/harness/tls/tls.crt"
	}
	pem, err := os.ReadFile(caPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		fmt.Fprintln(os.Stderr, "could not parse CA certificate")
		os.Exit(1)
	}
	tlsConfig := &tls.Config{RootCAs: pool}
	if certPath := os.Getenv("PQ_CLIENT_CERT"); certPath != "" {
		keyPath := os.Getenv("PQ_CLIENT_KEY")
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,
		},
	}
	resp, err := client.Get(url)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if resp.StatusCode != 200 || !strings.Contains(string(body), "kex=") {
		fmt.Fprintf(os.Stderr, "unexpected response %d\n", resp.StatusCode)
		os.Exit(1)
	}
	os.Stdout.Write(body)
}
