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
	"time"
)

type config struct {
	AttemptID string `json:"attempt_id"`
	Upstream  string `json:"upstream"`
}

func readFirstRecord(client net.Conn) ([]byte, string, error) {
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	header := make([]byte, 5)
	if _, err := io.ReadFull(client, header); err != nil {
		return nil, "", err
	}
	length := int(binary.BigEndian.Uint16(header[3:5]))
	if length < 0 || length > 65535 {
		return header, "", fmt.Errorf("invalid TLS record length %d", length)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(client, body); err != nil {
		return append(header, body...), "", err
	}
	_ = client.SetReadDeadline(time.Time{})
	random := ""
	// TLS record type 0x16 (handshake); handshake type 0x01 (ClientHello);
	// layout: record 5 bytes + handshake header 4 + legacy_version 2 + random 32.
	if header[0] == 0x16 && len(body) >= 4+2+32 && body[0] == 0x01 {
		random = hex.EncodeToString(body[4+2 : 4+2+32])
	}
	return append(header, body...), random, nil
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
	first, random, readErr := readFirstRecord(client)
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
	fmt.Fprintf(f, "attempt_id=%s proxy_accept client=%s upstream=%s upstream_local=%s client_hello_random=%s\n",
		cfg.AttemptID, client.RemoteAddr().String(), cfg.Upstream, local, random)
	_ = f.Sync()
	if _, err := upstream.Write(first); err != nil {
		fmt.Fprintf(f, "attempt_id=%s proxy_write_error=%v\n", cfg.AttemptID, err)
		_ = f.Sync()
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, client)
		if tcp, ok := upstream.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		if tcp, ok := client.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
	fmt.Fprintf(f, "attempt_id=%s proxy_close\n", cfg.AttemptID)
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
