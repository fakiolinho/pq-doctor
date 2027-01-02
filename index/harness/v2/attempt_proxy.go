// Per-worker TCP connection-marker proxy for reused reference servers.
// It listens on :8443, reads the first TLS record (ClientHello) from each
// connection, logs the attempt id, ClientHello random and upstream local
// address/port, then relays the record and the rest of the connection.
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
}

func parseClientHello(body []byte) (string, string, string, string) {
	if len(body) < 4+2+32+1 || body[0] != 0x01 {
		return "", "", "", ""
	}
	random := hex.EncodeToString(body[4+2 : 4+2+32])
	pos := 4 + 2 + 32
	sidLen := int(body[pos])
	pos += 1 + sidLen
	if pos+2 > len(body) {
		return random, "", "", ""
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2 + csLen
	if pos >= len(body) {
		return random, "", "", ""
	}
	compLen := int(body[pos])
	pos += 1 + compLen
	if pos+2 > len(body) {
		return random, "", "", ""
	}
	extLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	extEnd := pos + extLen
	if extEnd > len(body) {
		extEnd = len(body)
	}
	var groups []string
	var shares []string
	var sigs []string
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extSize := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extSize > extEnd {
			break
		}
		data := body[pos : pos+extSize]
		if extType == 0x000a && len(data) >= 2 {
			listLen := int(binary.BigEndian.Uint16(data[:2]))
			end := 2 + listLen
			if end > len(data) {
				end = len(data)
			}
			for i := 2; i+2 <= end; i += 2 {
				groups = append(groups, fmt.Sprintf("%04x", binary.BigEndian.Uint16(data[i:i+2])))
			}
		} else if extType == 0x0033 && len(data) >= 2 {
			listLen := int(binary.BigEndian.Uint16(data[:2]))
			end := 2 + listLen
			if end > len(data) {
				end = len(data)
			}
			i := 2
			for i+4 <= end {
				group := binary.BigEndian.Uint16(data[i : i+2])
				keyLen := int(binary.BigEndian.Uint16(data[i+2 : i+4]))
				i += 4 + keyLen
				shares = append(shares, fmt.Sprintf("%04x", group))
			}
		} else if extType == 0x000d && len(data) >= 2 {
			listLen := int(binary.BigEndian.Uint16(data[:2]))
			end := 2 + listLen
			if end > len(data) {
				end = len(data)
			}
			for i := 2; i+2 <= end; i += 2 {
				sigs = append(sigs, fmt.Sprintf("%04x", binary.BigEndian.Uint16(data[i:i+2])))
			}
		}
		pos += extSize
	}
	return random, strings.Join(groups, ","), strings.Join(shares, ","), strings.Join(sigs, ",")
}

func readFirstRecord(client net.Conn) ([]byte, string, string, string, string, error) {
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	header := make([]byte, 5)
	if _, err := io.ReadFull(client, header); err != nil {
		return nil, "", "", "", "", err
	}
	length := int(binary.BigEndian.Uint16(header[3:5]))
	if length < 0 || length > 65535 {
		return header, "", "", "", "", fmt.Errorf("invalid TLS record length %d", length)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(client, body); err != nil {
		return append(header, body...), "", "", "", "", err
	}
	_ = client.SetReadDeadline(time.Time{})
	random, groups, shares, sigs := "", "", "", ""
	if header[0] == 0x16 {
		random, groups, shares, sigs = parseClientHello(body)
	}
	return append(header, body...), random, groups, shares, sigs, nil
}

func readConfig(path string) (config, bool) {
	var cfg config
	deadline := time.Now().Add(500 * time.Millisecond)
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

func relayTLS(dst net.Conn, src net.Conn, direction string, f *os.File, logMu *sync.Mutex, attemptID string) {
	header := make([]byte, 5)
	for {
		n, err := io.ReadFull(src, header)
		if n > 0 {
			if _, werr := dst.Write(header[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
		length := int(binary.BigEndian.Uint16(header[3:5]))
		body := make([]byte, length)
		m, rerr := io.ReadFull(src, body)
		if m > 0 {
			if _, werr := dst.Write(body[:m]); werr != nil {
				return
			}
		}
		if rerr == nil && header[0] == 0x15 && len(body) >= 2 {
			// Plaintext TLS Alert record: level and description are the first two bytes.
			logMu.Lock()
			fmt.Fprintf(f, "attempt_id=%s proxy_alert direction=%s level=%d description=%d\n",
				attemptID, direction, int(body[0]), int(body[1]))
			_ = f.Sync()
			logMu.Unlock()
		}
		if rerr != nil {
			return
		}
	}
}

func handle(client net.Conn, configPath string, attemptsDir string) {
	defer client.Close()
	cfg, ok := readConfig(configPath)
	if !ok {
		return
	}
	_ = os.MkdirAll(attemptsDir, 0755)
	f, err := os.OpenFile(filepath.Join(attemptsDir, cfg.AttemptID+".log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	first, random, groups, shares, sigs, readErr := readFirstRecord(client)
	if readErr != nil {
		fmt.Fprintf(f, "attempt_id=%s proxy_read_error=%v\n", cfg.AttemptID, readErr)
		_ = f.Sync()
		return
	}
	upstream, err := net.DialTimeout("tcp", cfg.Upstream, 5*time.Second)
	if err != nil {
		fmt.Fprintf(f, "attempt_id=%s proxy_connect_error=%v\n", cfg.AttemptID, err)
		_ = f.Sync()
		return
	}
	defer upstream.Close()
	local := upstream.LocalAddr().String()
	fmt.Fprintf(f, "attempt_id=%s proxy_accept client=%s upstream=%s upstream_local=%s client_hello_random=%s client_supported_groups=%s client_key_share_groups=%s client_signature_algorithms=%s\n",
		cfg.AttemptID, client.RemoteAddr().String(), cfg.Upstream, local, random, groups, shares, sigs)
	_ = f.Sync()
	if _, err := upstream.Write(first); err != nil {
		fmt.Fprintf(f, "attempt_id=%s proxy_write_error=%v\n", cfg.AttemptID, err)
		_ = f.Sync()
		return
	}
	var logMu sync.Mutex
	done := make(chan struct{}, 2)
	go func() {
		relayTLS(upstream, client, "client_to_server", f, &logMu, cfg.AttemptID)
		if tcp, ok := upstream.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		relayTLS(client, upstream, "server_to_client", f, &logMu, cfg.AttemptID)
		if tcp, ok := client.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
	logMu.Lock()
	fmt.Fprintf(f, "attempt_id=%s proxy_close\n", cfg.AttemptID)
	_ = f.Sync()
	logMu.Unlock()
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
	_ = os.WriteFile(filepath.Join(dir, "ready"), []byte("ready\n"), 0644)
	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go handle(conn, configPath, attemptsDir)
	}
}
