// Per-attempt TCP proxy for the server-role harness.
//
// The proxy is deliberately the only place a per-attempt id is written. It
// records the wire ClientHello random (and ServerHello random/HRR, supported
// groups, key shares, signature algorithms, plaintext TLS alerts) so a
// measurement is bound to the client's own keylog/trace by a wire value, not
// by an id copied into both sides.
package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type config struct {
	AttemptID string `json:"attempt_id"`
	Upstream  string `json:"upstream"`
	Preamble  string `json:"preamble"`
}

var hrrRandom = mustHex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

type tlsHello struct {
	Random     string
	Groups     []string
	Shares     []string
	SigAlgs    []string
	Ciphers    []string
	HRR        bool
	Selected   string
	Version    string
	Cipher     string
	IsServer   bool
	SessionID  string
	Extensions []uint16
}

func hexList(values []string) string {
	return strings.Join(values, ",")
}

func parseExtensions(data []byte) map[uint16][]byte {
	exts := map[uint16][]byte{}
	pos := 0
	for pos+4 <= len(data) {
		typ := binary.BigEndian.Uint16(data[pos : pos+2])
		size := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if size < 0 || pos+size > len(data) {
			break
		}
		exts[typ] = data[pos : pos+size]
		pos += size
	}
	return exts
}

func parseGroups(value []byte) []string {
	if len(value) < 2 {
		return nil
	}
	n := int(binary.BigEndian.Uint16(value[:2]))
	end := 2 + n
	if end > len(value) {
		end = len(value)
	}
	var out []string
	for i := 2; i+2 <= end; i += 2 {
		out = append(out, fmt.Sprintf("%04x", binary.BigEndian.Uint16(value[i:i+2])))
	}
	return out
}

func parseShares(value []byte, server bool) []string {
	if server {
		if len(value) < 2 {
			return nil
		}
		return []string{fmt.Sprintf("%04x", binary.BigEndian.Uint16(value[:2]))}
	}
	if len(value) < 2 {
		return nil
	}
	n := int(binary.BigEndian.Uint16(value[:2]))
	end := 2 + n
	if end > len(value) {
		end = len(value)
	}
	pos := 2
	var out []string
	for pos+4 <= end {
		group := binary.BigEndian.Uint16(value[pos : pos+2])
		shLen := int(binary.BigEndian.Uint16(value[pos+2 : pos+4]))
		pos += 4 + shLen
		out = append(out, fmt.Sprintf("%04x", group))
	}
	return out
}

func parseU16List(value []byte) []string {
	if len(value) < 2 {
		return nil
	}
	n := int(binary.BigEndian.Uint16(value[:2]))
	end := 2 + n
	if end > len(value) {
		end = len(value)
	}
	var out []string
	for i := 2; i+2 <= end; i += 2 {
		out = append(out, fmt.Sprintf("%04x", binary.BigEndian.Uint16(value[i:i+2])))
	}
	return out
}

func parseCipherSuites(value []byte) []string {
	if len(value) < 2 {
		return nil
	}
	n := int(binary.BigEndian.Uint16(value[:2]))
	end := 2 + n
	if end > len(value) {
		end = len(value)
	}
	var out []string
	for i := 2; i+2 <= end; i += 2 {
		out = append(out, fmt.Sprintf("%04x", binary.BigEndian.Uint16(value[i:i+2])))
	}
	return out
}

func parseClientHello(msg []byte) (tlsHello, bool) {
	var out tlsHello
	if len(msg) < 4+2+32+1 || msg[0] != 1 {
		return out, false
	}
	msgLen := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
	if 4+msgLen > len(msg) {
		msgLen = len(msg) - 4
	}
	body := msg[4 : 4+msgLen]
	if len(body) < 34 {
		return out, false
	}
	out.Random = hex.EncodeToString(body[2:34])
	pos := 34
	if pos >= len(body) {
		return out, true
	}
	sidLen := int(body[pos])
	pos++
	if pos+sidLen > len(body) {
		return out, true
	}
	out.SessionID = hex.EncodeToString(body[pos : pos+sidLen])
	pos += sidLen
	if pos+2 > len(body) {
		return out, true
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+csLen > len(body) {
		return out, true
	}
	cs := make([]byte, 2+csLen)
	binary.BigEndian.PutUint16(cs[:2], uint16(csLen))
	copy(cs[2:], body[pos:pos+csLen])
	out.Ciphers = parseCipherSuites(cs)
	pos += csLen
	if pos >= len(body) {
		return out, true
	}
	compLen := int(body[pos])
	pos++
	pos += compLen
	if pos+2 > len(body) {
		return out, true
	}
	extLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	end := pos + extLen
	if end > len(body) {
		end = len(body)
	}
	exts := parseExtensions(body[pos:end])
	for typ := range exts {
		out.Extensions = append(out.Extensions, typ)
	}
	out.Groups = parseGroups(exts[0x000a])
	out.Shares = parseShares(exts[0x0033], false)
	out.SigAlgs = parseU16List(exts[0x000d])
	return out, true
}

func parseServerHello(msg []byte) (tlsHello, bool) {
	var out tlsHello
	out.IsServer = true
	if len(msg) < 4+2+32+1 || msg[0] != 2 {
		return out, false
	}
	msgLen := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
	if 4+msgLen > len(msg) {
		msgLen = len(msg) - 4
	}
	body := msg[4 : 4+msgLen]
	if len(body) < 38 {
		return out, false
	}
	random := body[2:34]
	out.Random = hex.EncodeToString(random)
	out.HRR = string(random) == string(hrrRandom)
	pos := 34
	sidLen := int(body[pos])
	pos++
	if pos+sidLen > len(body) {
		return out, true
	}
	pos += sidLen
	if pos+2 > len(body) {
		return out, true
	}
	out.Cipher = fmt.Sprintf("%04x", binary.BigEndian.Uint16(body[pos:pos+2]))
	pos += 2
	if pos >= len(body) {
		return out, true
	}
	pos++ // compression
	if pos+2 > len(body) {
		return out, true
	}
	extLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	end := pos + extLen
	if end > len(body) {
		end = len(body)
	}
	exts := parseExtensions(body[pos:end])
	if v, ok := exts[0x002b]; ok && len(v) >= 2 {
		out.Version = fmt.Sprintf("%04x", binary.BigEndian.Uint16(v[:2]))
	}
	if shares := parseShares(exts[0x0033], true); len(shares) > 0 {
		out.Selected = shares[0]
	}
	for typ := range exts {
		out.Extensions = append(out.Extensions, typ)
	}
	return out, true
}

type logWriter struct {
	mu sync.Mutex
	f  *os.File
}

func (l *logWriter) line(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(l.f, format+"\n", args...)
	_ = l.f.Sync()
}

type attemptState struct {
	mu             sync.Mutex
	clientHello    tlsHello
	hasClientHello bool
	serverHellos   []tlsHello
	finalServer    tlsHello
	hasFinalServer bool
	hrrSeen        bool
	alerts         []string
	preamble       string
	clientAddr     string
	upstreamAddr   string
	upstreamLocal  string
}

func (s *attemptState) serverSummary() (string, string, string, string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	random := ""
	group := ""
	cipher := ""
	version := ""
	hrr := s.hrrSeen
	if s.hasFinalServer {
		random = s.finalServer.Random
		group = s.finalServer.Selected
		cipher = s.finalServer.Cipher
		version = s.finalServer.Version
	}
	return random, group, cipher, version, hrr
}

// splitHandshake returns complete handshake messages from a growing buffer.
func takeHandshakes(buffer *[]byte) [][]byte {
	var out [][]byte
	for len(*buffer) >= 4 {
		n := int((*buffer)[1])<<16 | int((*buffer)[2])<<8 | int((*buffer)[3])
		if len(*buffer) < 4+n {
			break
		}
		msg := make([]byte, 4+n)
		copy(msg, (*buffer)[:4+n])
		out = append(out, msg)
		*buffer = (*buffer)[4+n:]
	}
	return out
}

func readRecord(conn net.Conn) (byte, uint16, []byte, error) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		return 0, 0, nil, err
	}
	length := int(binary.BigEndian.Uint16(header[3:5]))
	if length < 0 || length > 18432 {
		return 0, 0, nil, fmt.Errorf("invalid TLS record length %d", length)
	}
	version := binary.BigEndian.Uint16(header[1:3])
	body := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(conn, body); err != nil {
			return header[0], version, body, err
		}
	}
	return header[0], version, body, nil
}

func writeRecord(conn net.Conn, typ byte, version uint16, body []byte) error {
	header := make([]byte, 5)
	header[0] = typ
	binary.BigEndian.PutUint16(header[1:3], version)
	binary.BigEndian.PutUint16(header[3:5], uint16(len(body)))
	if _, err := conn.Write(header); err != nil {
		return err
	}
	if len(body) > 0 {
		_, err := conn.Write(body)
		return err
	}
	return nil
}

func logAlert(lw *logWriter, attemptID, direction string, body []byte) {
	if len(body) < 2 {
		return
	}
	level := int(body[0])
	desc := int(body[1])
	lw.line("attempt_id=%s proxy_alert direction=%s level=%d description=%d", attemptID, direction, level, desc)
}

func relayTLS(src, dst net.Conn, direction string, lw *logWriter, state *attemptState, attemptID string) {
	var hsBuf []byte
	for {
		typ, version, body, err := readRecord(src)
		if len(body) > 0 || err == nil {
			if werr := writeRecord(dst, typ, version, body); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
		switch typ {
		case 0x15:
			logAlert(lw, attemptID, direction, body)
		case 0x16:
			hsBuf = append(hsBuf, body...)
			for _, msg := range takeHandshakes(&hsBuf) {
				if len(msg) == 0 {
					continue
				}
				switch msg[0] {
				case 1:
					hello, ok := parseClientHello(msg)
					if ok {
						lw.line("attempt_id=%s proxy_client_hello2 random=%s groups=%s shares=%s",
							attemptID, hello.Random, hexList(hello.Groups), hexList(hello.Shares))
					}
				case 2:
					hello, ok := parseServerHello(msg)
					if ok {
						lw.line("attempt_id=%s proxy_server_hello random=%s hrr=%t selected_group=%s cipher=%s version=%s",
							attemptID, hello.Random, hello.HRR, hello.Selected, hello.Cipher, hello.Version)
						state.mu.Lock()
						state.serverHellos = append(state.serverHellos, hello)
						if hello.HRR {
							state.hrrSeen = true
						} else {
							state.finalServer = hello
							state.hasFinalServer = true
						}
						state.mu.Unlock()
					}
				}
			}
		}
	}
}

func relaySSH(src, dst net.Conn, lw *logWriter, state *attemptState, attemptID, direction string) {
	buf := make([]byte, 32*1024)
	first := true
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
			if first {
				first = false
				lw.line("attempt_id=%s proxy_ssh_first direction=%s bytes=%d hex=%s",
					attemptID, direction, n, hex.EncodeToString(buf[:min(n, 64)]))
			}
		}
		if err != nil {
			return
		}
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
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

func writeSummary(lw *logWriter, state *attemptState, attemptID string) {
	random, group, cipher, version, hrr := state.serverSummary()
	lw.line("attempt_id=%s proxy_tls server_hello_random=%s hello_retry_request=%t server_selected_group=%s server_hello_cipher=%s server_hello_version=%s",
		attemptID, random, hrr, group, cipher, version)
}

func handle(client net.Conn, cfg config, attemptsDir string) {
	defer client.Close()
	_ = os.MkdirAll(attemptsDir, 0755)
	path := filepath.Join(attemptsDir, cfg.AttemptID+".log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0644)
	if err != nil {
		f, err = os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		if err != nil {
			return
		}
	}
	defer f.Close()
	lw := &logWriter{f: f}
	state := &attemptState{
		preamble:   cfg.Preamble,
		clientAddr: client.RemoteAddr().String(),
	}
	if cfg.Preamble == "" {
		state.preamble = "direct"
	}
	upstream, err := net.DialTimeout("tcp", cfg.Upstream, 5*time.Second)
	if err != nil {
		lw.line("attempt_id=%s proxy_connect_error=%v", cfg.AttemptID, err)
		return
	}
	defer upstream.Close()
	state.upstreamAddr = cfg.Upstream
	state.upstreamLocal = upstream.LocalAddr().String()
	lw.line("attempt_id=%s proxy_connect client=%s upstream=%s upstream_local=%s preamble=%s",
		cfg.AttemptID, state.clientAddr, cfg.Upstream, state.upstreamLocal, state.preamble)

	if state.preamble == "ssh" {
		lw.line("attempt_id=%s proxy_accept client=%s upstream=%s upstream_local=%s preamble=ssh",
			cfg.AttemptID, state.clientAddr, cfg.Upstream, state.upstreamLocal)
		done := make(chan struct{}, 2)
		go func() {
			relaySSH(client, upstream, lw, state, cfg.AttemptID, "client_to_server")
			if tcp, ok := upstream.(*net.TCPConn); ok {
				_ = tcp.CloseWrite()
			}
			done <- struct{}{}
		}()
		go func() {
			relaySSH(upstream, client, lw, state, cfg.AttemptID, "server_to_client")
			if tcp, ok := client.(*net.TCPConn); ok {
				_ = tcp.CloseWrite()
			}
			done <- struct{}{}
		}()
		<-done
		<-done
		lw.line("attempt_id=%s proxy_close", cfg.AttemptID)
		return
	}

	switch state.preamble {
	case "postgres":
		req := make([]byte, 8)
		if _, err := io.ReadFull(client, req); err != nil {
			lw.line("attempt_id=%s proxy_read_error=%v", cfg.AttemptID, err)
			return
		}
		if _, err := upstream.Write(req); err != nil {
			lw.line("attempt_id=%s proxy_write_error=%v", cfg.AttemptID, err)
			return
		}
		resp := make([]byte, 1)
		if _, err := io.ReadFull(upstream, resp); err != nil {
			lw.line("attempt_id=%s proxy_read_error=%v", cfg.AttemptID, err)
			return
		}
		if _, err := client.Write(resp); err != nil {
			lw.line("attempt_id=%s proxy_write_error=%v", cfg.AttemptID, err)
			return
		}
		lw.line("attempt_id=%s proxy_preamble type=postgres request=%s response=%s", cfg.AttemptID, hex.EncodeToString(req), hex.EncodeToString(resp))
		if resp[0] != 'S' {
			lw.line("attempt_id=%s proxy_close", cfg.AttemptID)
			return
		}
	case "mysql":
		greetingSeq, greeting, err := readMySQLPacket(upstream)
		if err != nil {
			lw.line("attempt_id=%s proxy_read_error=%v", cfg.AttemptID, err)
			return
		}
		if err := writeMySQLPacket(client, greetingSeq, greeting); err != nil {
			lw.line("attempt_id=%s proxy_write_error=%v", cfg.AttemptID, err)
			return
		}
		lw.line("attempt_id=%s proxy_preamble type=mysql greeting=%s", cfg.AttemptID, hex.EncodeToString(greeting))
		reqSeq, payload, err := readMySQLPacket(client)
		if err != nil {
			lw.line("attempt_id=%s proxy_read_error=%v", cfg.AttemptID, err)
			return
		}
		if err := writeMySQLPacket(upstream, reqSeq, payload); err != nil {
			lw.line("attempt_id=%s proxy_write_error=%v", cfg.AttemptID, err)
			return
		}
		lw.line("attempt_id=%s proxy_preamble type=mysql request=%s", cfg.AttemptID, hex.EncodeToString(payload))
	}

	// Read the first TLS record (ClientHello). Preamble has already been relayed.
	typ, version, body, err := readRecord(client)
	if err != nil {
		lw.line("attempt_id=%s proxy_read_error=%v", cfg.AttemptID, err)
		return
	}
	if err := writeRecord(upstream, typ, version, body); err != nil {
		lw.line("attempt_id=%s proxy_write_error=%v", cfg.AttemptID, err)
		return
	}
	var clientHello tlsHello
	hasHello := false
	if typ == 0x16 {
		hello, ok := parseClientHello(body)
		if ok {
			clientHello = hello
			hasHello = true
			state.mu.Lock()
			state.clientHello = hello
			state.hasClientHello = true
			state.mu.Unlock()
		}
	}
	if typ == 0x15 {
		logAlert(lw, cfg.AttemptID, "client_to_server", body)
	}
	random := ""
	groups := ""
	shares := ""
	sigalgs := ""
	ciphers := ""
	if hasHello {
		random = clientHello.Random
		groups = hexList(clientHello.Groups)
		shares = hexList(clientHello.Shares)
		sigalgs = hexList(clientHello.SigAlgs)
		ciphers = hexList(clientHello.Ciphers)
	}
	lw.line("attempt_id=%s proxy_accept client=%s upstream=%s upstream_local=%s preamble=%s client_hello_random=%s client_supported_groups=%s client_key_share_groups=%s client_signature_algorithms=%s client_cipher_suites=%s",
		cfg.AttemptID, state.clientAddr, cfg.Upstream, state.upstreamLocal, state.preamble,
		random, groups, shares, sigalgs, ciphers)
	if hasHello {
		lw.line("attempt_id=%s proxy_client_hello random=%s groups=%s shares=%s sigalgs=%s",
			cfg.AttemptID, random, groups, shares, sigalgs)
	}
	done := make(chan struct{}, 2)
	go func() {
		relayTLS(client, upstream, "client_to_server", lw, state, cfg.AttemptID)
		if tcp, ok := upstream.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		relayTLS(upstream, client, "server_to_client", lw, state, cfg.AttemptID)
		if tcp, ok := client.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
	writeSummary(lw, state, cfg.AttemptID)
	lw.line("attempt_id=%s proxy_close", cfg.AttemptID)
}

func readConfig(path string) (config, bool) {
	var cfg config
	deadline := time.Now().Add(750 * time.Millisecond)
	for {
		data, err := os.ReadFile(path)
		if err == nil && json.Unmarshal(data, &cfg) == nil && cfg.Upstream != "" && cfg.AttemptID != "" {
			return cfg, true
		}
		if time.Now().After(deadline) {
			return config{}, false
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func main() {
	dir := os.Getenv("CONFIG_DIR")
	if dir == "" {
		dir = "/config"
	}
	configPath := os.Getenv("CONFIG_FILE")
	if configPath == "" {
		configPath = filepath.Join(dir, "current.json")
	}
	attemptsDir := os.Getenv("ATTEMPTS_DIR")
	if attemptsDir == "" {
		attemptsDir = filepath.Join(dir, "attempts")
	}
	_ = os.MkdirAll(filepath.Dir(configPath), 0755)
	_ = os.MkdirAll(attemptsDir, 0755)
	ln, err := net.Listen("tcp", ":8443")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_ = os.WriteFile(filepath.Join(filepath.Dir(configPath), "ready"), []byte("ready\n"), 0644)
	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			cfg, ok := readConfig(configPath)
			if !ok {
				_ = c.Close()
				return
			}
			handle(c, cfg, attemptsDir)
		}(conn)
	}
}
