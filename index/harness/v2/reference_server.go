// Minimal Go crypto/tls reference server for measurement-rules v2.
// Usage: reference_server.go <cert> <key> <ca> <mode>
// mode: plain | pqonly | mtls
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
)

func main() {
	if len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "usage: reference_server.go cert key ca mode")
		os.Exit(2)
	}
	certPath, keyPath, caPath, mode := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		panic(err)
	}
	cfg.Certificates = []tls.Certificate{cert}
	if mode == "pqonly" {
		cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	if mode == "mtls" {
		pem, err := os.ReadFile(caPath)
		if err != nil {
			panic(err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			panic("cannot load client CA")
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := r.TLS
		group := state.CurveID.String()
		fmt.Printf("request kex=%s version=%x alpn=%q sni=%q\n", group, state.Version, state.NegotiatedProtocol, state.ServerName)
		if len(state.PeerCertificates) > 0 {
			fmt.Printf("peer_cert=%s\n", state.PeerCertificates[0].Subject.CommonName)
		}
		fmt.Fprintf(w, "kex=%s\n", group)
	})
	server := &http.Server{Addr: ":8443", TLSConfig: cfg, Handler: handler}
	fmt.Println("listening")
	if err := server.ListenAndServeTLS("", ""); err != nil {
		panic(err)
	}
}
