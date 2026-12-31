// Minimal TLS 1.3 client for pq-lab. Usage:
//   go run . <host:port> <sni> <root.pem>
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

func main() {
	if len(os.Args) < 4 {
		fmt.Fprintln(os.Stderr, "usage: go run . <host:port> <sni> <root.pem>")
		os.Exit(2)
	}
	addr, sni, rootFile := os.Args[1], os.Args[2], os.Args[3]
	pem, err := os.ReadFile(rootFile)
	if err != nil {
		fmt.Println("ERROR reading root:", err)
		os.Exit(1)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		fmt.Println("ERROR no certificate in root file")
		os.Exit(1)
	}
	cfg := &tls.Config{
		ServerName: sni,
		RootCAs:    pool,
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"},
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		fmt.Printf("ERROR handshake: %v\n", err)
		os.Exit(1)
	}
	defer conn.Close()
	st := conn.ConnectionState()
	fmt.Printf("version=TLS1.3 cipher=%s alpn=%s verified_chains=%d\n",
		tls.CipherSuiteName(st.CipherSuite), st.NegotiatedProtocol, len(st.VerifiedChains))
	fmt.Fprintf(conn, "GET /hello.json HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", sni)
	body, err := io.ReadAll(conn)
	if err != nil {
		fmt.Println("ERROR read:", err)
		os.Exit(1)
	}
	fmt.Print(string(body))
}
