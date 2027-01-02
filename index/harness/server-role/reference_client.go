// Go 1.27 / crypto/tls reference client for the server-role harness.
//
// It speaks direct TLS, PostgreSQL SSLRequest and MySQL SSLRequest preambles,
// uses TLS 1.3 only, disables session tickets/resumption, writes a
// KeyLogWriter file carrying the wire ClientHello random, and records the
// negotiated group and peer certificate facts without any harness attempt id.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

type result struct {
	OK               bool             `json:"ok"`
	Error            string           `json:"error,omitempty"`
	ErrorClass       string           `json:"error_class,omitempty"`
	DurationSeconds  float64          `json:"duration_seconds"`
	Preamble         string           `json:"preamble"`
	PreambleResponse string           `json:"preamble_response,omitempty"`
	TLSVersion       string           `json:"tls_version,omitempty"`
	CipherSuite      string           `json:"cipher_suite,omitempty"`
	SelectedGroup    string           `json:"selected_group,omitempty"`
	DidResume        bool             `json:"did_resume"`
	ALPN             string           `json:"alpn,omitempty"`
	ServerName       string           `json:"server_name,omitempty"`
	VerifiedChains   int              `json:"verified_chains"`
	PeerCertificates []map[string]any `json:"peer_certificates,omitempty"`
	ClientLocalAddr  string           `json:"client_local_addr,omitempty"`
	PostHandshakeErr string           `json:"post_handshake_error,omitempty"`
	HTTPStatusLine   string           `json:"http_status_line,omitempty"`
	ClientHelloRandom string          `json:"client_hello_random,omitempty"`
	PostgresResponse  string          `json:"postgres_response,omitempty"`
}

type tapConn struct {
	net.Conn
	mu  sync.Mutex
	buf []byte
}

func (t *tapConn) Write(b []byte) (int, error) {
	n, err := t.Conn.Write(b)
	t.mu.Lock()
	if len(t.buf) < 128*1024 && n > 0 {
		t.buf = append(t.buf, b[:n]...)
	}
	t.mu.Unlock()
	return n, err
}

// clientHelloRandom extracts the wire ClientHello random from this client's
// own written bytes. It needs no proxy cooperation and works even when the
// handshake fails before any traffic secret is derived.
func (t *tapConn) clientHelloRandom() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	buf := t.buf
	pos := 0
	for pos+5 <= len(buf) {
		typ := buf[pos]
		length := int(buf[pos+3])<<8 | int(buf[pos+4])
		header := pos + 5
		end := header + length
		if end > len(buf) {
			if typ == 0x16 && len(buf) >= header+6+32 {
				body := buf[header:]
				if len(body) >= 38 && body[0] == 1 {
					return hex.EncodeToString(body[6:38])
				}
			}
			break
		}
		if typ == 0x16 {
			body := buf[header:end]
			if len(body) >= 38 && body[0] == 1 {
				return hex.EncodeToString(body[6:38])
			}
		}
		pos = end
	}
	return ""
}

func appendClientHelloRandom(keylogPath, random string) {
	if keylogPath == "" || random == "" {
		return
	}
	f, err := os.OpenFile(keylogPath, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "CLIENT_HELLO_RANDOM %s 00\n", random)
}

var curveByName = map[string]tls.CurveID{
	"x25519":             tls.X25519,
	"secp256r1":          tls.CurveP256,
	"p256":               tls.CurveP256,
	"secp384r1":          tls.CurveP384,
	"p384":               tls.CurveP384,
	"secp521r1":          tls.CurveP521,
	"p521":               tls.CurveP521,
	"x25519mlkem768":     tls.X25519MLKEM768,
	"secp256r1mlkem768":  tls.SecP256r1MLKEM768,
	"secp384r1mlkem1024": tls.SecP384r1MLKEM1024,
	"mlkem1024":          tls.MLKEM1024,
}

func parseGroups(spec string) ([]tls.CurveID, error) {
	var out []tls.CurveID
	for _, raw := range strings.Split(spec, ",") {
		name := strings.ToLower(strings.TrimSpace(raw))
		if name == "" {
			continue
		}
		id, ok := curveByName[name]
		if !ok {
			return nil, fmt.Errorf("unsupported Go group %q", name)
		}
		out = append(out, id)
	}
	return out, nil
}

func publicKeyParameterSet(cert *x509.Certificate) (string, string) {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki); err != nil {
		return "", ""
	}
	oid := spki.Algorithm.Algorithm.String()
	switch oid {
	case "2.16.840.1.101.3.4.3.17":
		return "ML-DSA-44", oid
	case "2.16.840.1.101.3.4.3.18":
		return "ML-DSA-65", oid
	case "2.16.840.1.101.3.4.3.19":
		return "ML-DSA-87", oid
	}
	return "", oid
}

func certFacts(cert *x509.Certificate) map[string]any {
	raw, _ := x509.MarshalPKIXPublicKey(cert.PublicKey)
	pubHash := ""
	if len(raw) > 0 {
		h := sha256.Sum256(raw)
		pubHash = hex.EncodeToString(h[:])
	}
	leafHash := sha256.Sum256(cert.Raw)
	paramSet, pubOID := publicKeyParameterSet(cert)
	return map[string]any{
		"subject":                  cert.Subject.String(),
		"issuer":                   cert.Issuer.String(),
		"public_key_algorithm":     cert.PublicKeyAlgorithm.String(),
		"public_key_parameter_set": paramSet,
		"public_key_oid":           pubOID,
		"signature_algorithm":      cert.SignatureAlgorithm.String(),
		"serial_number":            cert.SerialNumber.String(),
		"sha256":                   hex.EncodeToString(leafHash[:]),
		"public_key_sha256":        pubHash,
		"dns_names":                cert.DNSNames,
		"is_ca":                    cert.IsCA,
		"key_usage":                int(cert.KeyUsage),
	}
}

func classifyError(err error) string {
	if err == nil {
		return ""
	}
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "remote error: tls:"):
		return "remote_tls_alert"
	case strings.Contains(text, "local error: tls:"):
		return "local_tls_error"
	case strings.Contains(text, "certificate"):
		return "certificate_error"
	case strings.Contains(text, "timeout"), strings.Contains(text, "deadline"):
		return "timeout"
	case strings.Contains(text, "connection refused"), strings.Contains(text, "connection reset"):
		return "socket_error"
	case strings.Contains(text, "eof"):
		return "eof"
	default:
		return "tls_error"
	}
}

func writeResult(path string, r result) {
	if path == "" {
		return
	}
	data, _ := json.MarshalIndent(r, "", "  ")
	data = append(data, '\n')
	_ = os.WriteFile(path, data, 0644)
}

func readMySQLPacket(conn net.Conn) (byte, []byte, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return 0, nil, err
	}
	length := int(header[0]) | int(header[1])<<8 | int(header[2])<<16
	if length < 0 || length > 16<<20 {
		return 0, nil, fmt.Errorf("invalid MySQL packet length %d", length)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return 0, nil, err
	}
	return header[3], payload, nil
}

func writeMySQLPacket(conn net.Conn, seq byte, payload []byte) error {
	length := len(payload)
	header := []byte{byte(length), byte(length >> 8), byte(length >> 16), seq}
	if _, err := conn.Write(header); err != nil {
		return err
	}
	if len(payload) > 0 {
		_, err := conn.Write(payload)
		return err
	}
	return nil
}

func mysqlSSLRequest(conn net.Conn) (string, error) {
	seq, greeting, err := readMySQLPacket(conn)
	if err != nil {
		return "", fmt.Errorf("read MySQL server greeting: %w", err)
	}
	if len(greeting) < 1 {
		return "", errors.New("empty MySQL server greeting")
	}
	// CLIENT_LONG_PASSWORD | CLIENT_PROTOCOL_41 | CLIENT_SSL |
	// CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH
	capabilities := uint32(0x00000001 | 0x00000200 | 0x00000800 | 0x00008000 | 0x00080000)
	payload := make([]byte, 32)
	payload[0] = byte(capabilities)
	payload[1] = byte(capabilities >> 8)
	payload[2] = byte(capabilities >> 16)
	payload[3] = byte(capabilities >> 24)
	payload[4] = 0x00
	payload[5] = 0x00
	payload[6] = 0x00
	payload[7] = 0x01 // max packet size 16 MiB
	payload[8] = 45   // utf8mb4_general_ci
	if err := writeMySQLPacket(conn, seq+1, payload); err != nil {
		return "", fmt.Errorf("write MySQL SSLRequest: %w", err)
	}
	return fmt.Sprintf("seq=%d greeting=%d ssl_request=%d", seq, len(greeting), len(payload)), nil
}

func main() {
	addr := flag.String("addr", "subject:8443", "TCP address to connect to")
	serverName := flag.String("server-name", "subject", "SNI and certificate hostname")
	mode := flag.String("mode", "default", "default|pqonly|k4|classical|groups")
	groups := flag.String("groups", "", "comma-separated Go group names")
	caPath := flag.String("ca", "/harness/tls/ca.crt", "trust anchor PEM")
	certPath := flag.String("cert", "", "client certificate PEM")
	keyPath := flag.String("key", "", "client key PEM")
	keylogPath := flag.String("keylog", "/harness/run/keylog.txt", "KeyLogWriter output path")
	outPath := flag.String("out", "/harness/run/result.json", "JSON result output path")
	preamble := flag.String("preamble", "direct", "direct|postgres|mysql")
	timeoutSeconds := flag.Float64("timeout", 12.0, "overall timeout in seconds")
	doHTTP := flag.Bool("http", false, "send a small HTTP request after the TLS handshake")
	flag.Parse()

	started := time.Now()
	r := result{Preamble: *preamble}

	caPEM, err := os.ReadFile(*caPath)
	if err != nil {
		r.Error = fmt.Sprintf("read CA %s: %v", *caPath, err)
		r.ErrorClass = "ca_error"
		r.DurationSeconds = time.Since(started).Seconds()
		writeResult(*outPath, r)
		fmt.Fprintln(os.Stderr, r.Error)
		os.Exit(1)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		r.Error = fmt.Sprintf("could not parse CA certificate %s", *caPath)
		r.ErrorClass = "ca_error"
		r.DurationSeconds = time.Since(started).Seconds()
		writeResult(*outPath, r)
		fmt.Fprintln(os.Stderr, r.Error)
		os.Exit(1)
	}

	var keylogFile *os.File
	if *keylogPath != "" {
		keylogFile, err = os.Create(*keylogPath)
		if err != nil {
			r.Error = fmt.Sprintf("create keylog %s: %v", *keylogPath, err)
			r.ErrorClass = "keylog_error"
			r.DurationSeconds = time.Since(started).Seconds()
			writeResult(*outPath, r)
			fmt.Fprintln(os.Stderr, r.Error)
			os.Exit(1)
		}
		defer keylogFile.Close()
	}

	tlsConfig := &tls.Config{
		RootCAs:                pool,
		ServerName:             *serverName,
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		ClientSessionCache:     nil,
	}
	if keylogFile != nil {
		tlsConfig.KeyLogWriter = keylogFile
	}
	if *certPath != "" && *keyPath != "" {
		cert, err := tls.LoadX509KeyPair(*certPath, *keyPath)
		if err != nil {
			r.Error = fmt.Sprintf("load client key pair: %v", err)
			r.ErrorClass = "client_key_error"
			r.DurationSeconds = time.Since(started).Seconds()
			writeResult(*outPath, r)
			fmt.Fprintln(os.Stderr, r.Error)
			os.Exit(1)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}
	switch *mode {
	case "default":
	case "pqonly":
		tlsConfig.CurvePreferences = []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.MLKEM1024,
		}
	case "k4":
		tlsConfig.CurvePreferences = []tls.CurveID{tls.MLKEM1024, tls.SecP384r1MLKEM1024}
	case "classical":
		tlsConfig.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	case "groups":
		g, err := parseGroups(*groups)
		if err != nil {
			r.Error = err.Error()
			r.ErrorClass = "groups_error"
			r.DurationSeconds = time.Since(started).Seconds()
			writeResult(*outPath, r)
			fmt.Fprintln(os.Stderr, r.Error)
			os.Exit(1)
		}
		tlsConfig.CurvePreferences = g
	default:
		r.Error = fmt.Sprintf("unknown mode %q", *mode)
		r.ErrorClass = "usage_error"
		r.DurationSeconds = time.Since(started).Seconds()
		writeResult(*outPath, r)
		fmt.Fprintln(os.Stderr, r.Error)
		os.Exit(1)
	}

	timeout := time.Duration(*timeoutSeconds * float64(time.Second))
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	deadline := time.Now().Add(timeout)
	rawConn, err := net.DialTimeout("tcp", *addr, timeout)
	if err != nil {
		r.Error = err.Error()
		r.ErrorClass = classifyError(err)
		r.DurationSeconds = time.Since(started).Seconds()
		writeResult(*outPath, r)
		fmt.Fprintln(os.Stderr, r.Error)
		os.Exit(1)
	}
	defer rawConn.Close()
	r.ClientLocalAddr = rawConn.LocalAddr().String()
	_ = rawConn.SetDeadline(deadline)
	var tap *tapConn
	recordRandom := func() {
		if tap != nil {
			random := tap.clientHelloRandom()
			if random != "" {
				r.ClientHelloRandom = random
				appendClientHelloRandom(*keylogPath, random)
			}
		}
	}

	fail := func(err error, class string) {
		r.Error = err.Error()
		if class == "" {
			class = classifyError(err)
		}
		r.ErrorClass = class
		recordRandom()
		r.DurationSeconds = time.Since(started).Seconds()
		writeResult(*outPath, r)
		fmt.Fprintln(os.Stderr, r.Error)
		os.Exit(1)
	}

	if *preamble == "postgres" {
		req := []byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}
		if _, err := rawConn.Write(req); err != nil {
			fail(err, "")
		}
		resp := make([]byte, 1)
		if _, err := io.ReadFull(rawConn, resp); err != nil {
			fail(err, "")
		}
		r.PreambleResponse = hex.EncodeToString(resp)
		if resp[0] != 'S' {
			fail(errors.New("postgres SSLRequest was not accepted"), "preamble_error")
		}
	} else if *preamble == "mysql" {
		detail, err := mysqlSSLRequest(rawConn)
		if err != nil {
			fail(err, "preamble_error")
		}
		r.PreambleResponse = detail
	} else if *preamble != "direct" && *preamble != "" {
		fail(fmt.Errorf("unknown preamble %q", *preamble), "usage_error")
	}

	tap = &tapConn{Conn: rawConn}
	tlsConn := tls.Client(tap, tlsConfig)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		fail(err, "")
	}
	state := tlsConn.ConnectionState()
	r.TLSVersion = tls.VersionName(state.Version)
	r.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	r.SelectedGroup = state.CurveID.String()
	r.DidResume = state.DidResume
	r.ALPN = state.NegotiatedProtocol
	r.ServerName = state.ServerName
	r.VerifiedChains = len(state.VerifiedChains)
	for _, cert := range state.PeerCertificates {
		r.PeerCertificates = append(r.PeerCertificates, certFacts(cert))
	}
	if *preamble == "postgres" {
		startup := []byte{0x00, 0x00, 0x00, 0x25, 0x00, 0x03, 0x00, 0x00,
			0x75, 0x73, 0x65, 0x72, 0x00, 0x72, 0x6f, 0x6f, 0x74, 0x00,
			0x64, 0x61, 0x74, 0x61, 0x62, 0x61, 0x73, 0x65, 0x00,
			0x70, 0x6f, 0x73, 0x74, 0x67, 0x72, 0x65, 0x73, 0x00, 0x00}
		if _, err := tlsConn.Write(startup); err != nil {
			r.PostHandshakeErr = err.Error()
		} else {
			_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			resp := make([]byte, 4096)
			n, readErr := tlsConn.Read(resp)
			if n > 0 {
				r.PostgresResponse = fmt.Sprintf("%x", resp[:n])
			}
			if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, net.ErrClosed) {
				low := strings.ToLower(readErr.Error())
				if strings.Contains(low, "remote error: tls:") || strings.Contains(low, "local error: tls:") {
					r.OK = false
					r.Error = readErr.Error()
					r.ErrorClass = classifyError(readErr)
					recordRandom()
					r.DurationSeconds = time.Since(started).Seconds()
					writeResult(*outPath, r)
					fmt.Fprintln(os.Stderr, r.Error)
					os.Exit(1)
				}
				r.PostHandshakeErr = readErr.Error()
			}
		}
	}
	if *doHTTP {
		req := "GET / HTTP/1.1\r\nHost: " + *serverName + "\r\nConnection: close\r\n\r\n"
		if _, err := tlsConn.Write([]byte(req)); err != nil {
			r.PostHandshakeErr = err.Error()
		} else {
			buf := make([]byte, 8192)
			n, readErr := tlsConn.Read(buf)
			if n > 0 {
				line := string(buf[:n])
				if idx := strings.Index(line, "\n"); idx >= 0 {
					line = line[:idx]
				}
				r.HTTPStatusLine = strings.TrimSpace(strings.ReplaceAll(line, "\r", ""))
			}
			if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, net.ErrClosed) {
				r.PostHandshakeErr = readErr.Error()
				if strings.Contains(strings.ToLower(readErr.Error()), "remote error: tls:") ||
					strings.Contains(strings.ToLower(readErr.Error()), "local error: tls:") {
					r.OK = false
					r.Error = readErr.Error()
					r.ErrorClass = classifyError(readErr)
					recordRandom()
					r.DurationSeconds = time.Since(started).Seconds()
					writeResult(*outPath, r)
					fmt.Fprintln(os.Stderr, r.Error)
					os.Exit(1)
				}
			}
		}
	}
	r.OK = true
	recordRandom()
	r.DurationSeconds = time.Since(started).Seconds()
	writeResult(*outPath, r)
}
