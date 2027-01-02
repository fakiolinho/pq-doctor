// Minimal Go crypto/tls reference server for measurement-rules v2.
// Usage: reference_server.go <cert> <key> <ca> <mode>
// mode: plain | pqonly | mtls | classical-only | interim | group:<CurveID>
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
)

var curveNameByID = map[tls.CurveID]string{
	tls.X25519:             "X25519",
	tls.CurveP256:          "SecP256r1",
	tls.CurveP384:          "SecP384r1",
	tls.CurveP521:          "SecP521r1",
	tls.X25519MLKEM768:     "X25519MLKEM768",
	tls.SecP256r1MLKEM768:  "SecP256r1MLKEM768",
	tls.SecP384r1MLKEM1024: "SecP384r1MLKEM1024",
	tls.MLKEM1024:          "MLKEM1024",
}

var curveByName = map[string]tls.CurveID{
	"x25519":                tls.X25519,
	"secp256r1":             tls.CurveP256,
	"secp384r1":             tls.CurveP384,
	"secp521r1":             tls.CurveP521,
	"x25519mlkem768":        tls.X25519MLKEM768,
	"secp256r1mlkem768":     tls.SecP256r1MLKEM768,
	"secp384r1mlkem1024":    tls.SecP384r1MLKEM1024,
	"mlkem1024":             tls.MLKEM1024,
}

func main() {
	if len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "usage: reference_server.go cert key ca mode")
		os.Exit(2)
	}
	certPath, keyPath, caPath, mode := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true}
	cfg.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		names := make([]string, 0, len(chi.SupportedCurves))
		for _, curve := range chi.SupportedCurves {
			if name, ok := curveNameByID[curve]; ok {
				names = append(names, name)
			} else {
				names = append(names, fmt.Sprintf("0x%04x", uint16(curve)))
			}
		}
		fmt.Printf("client_hello supported_groups=%s hello_retry_request=%t\n", strings.Join(names, ","), chi.HelloRetryRequest)
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		panic(err)
	}
	cfg.Certificates = []tls.Certificate{cert}
	switch {
	case mode == "pqonly":
		cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	case mode == "classical-only":
		cfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	case mode == "interim":
		cfg.CurvePreferences = []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.MLKEM1024,
			tls.CurveP384,
		}
	case strings.HasPrefix(mode, "group:"):
		name := strings.ToLower(strings.TrimPrefix(mode, "group:"))
		curve, ok := curveByName[name]
		if !ok {
			fmt.Fprintf(os.Stderr, "unsupported Go group: %s\n", name)
			os.Exit(2)
		}
		cfg.CurvePreferences = []tls.CurveID{curve}
	case mode == "mtls":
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
	if len(cfg.CurvePreferences) == 0 {
		// Go 1.27 documented default group order (all PQ hybrids + classical);
		// unrestricted, matching crypto/tls default curvePreferenceOrder.
		cfg.CurvePreferences = []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.MLKEM1024,
			tls.CurveP384,
			tls.CurveP521,
			tls.X25519,
			tls.CurveP256,
		}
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
	server := &http.Server{
		Addr:      ":8443",
		TLSConfig: cfg,
		Handler:   handler,
		ConnState: func(conn net.Conn, state http.ConnState) {
			if state == http.StateNew {
				fmt.Printf("tcp_accept remote=%s\n", conn.RemoteAddr().String())
			}
		},
	}
	fmt.Println("listening")
	if err := server.ListenAndServeTLS("", ""); err != nil {
		panic(err)
	}
}
