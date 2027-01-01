// Per-worker TCP connection-marker proxy for reused reference servers.
// It listens on :8443 and forwards each connection to the upstream from
// /config/current.json, logging an attempt_id marker for every connection.
package main

import (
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

func handle(client net.Conn, dir string) {
	defer client.Close()
	data, err := os.ReadFile(filepath.Join(dir, "current.json"))
	if err != nil {
		return
	}
	var cfg config
	if json.Unmarshal(data, &cfg) != nil || cfg.Upstream == "" || cfg.AttemptID == "" {
		return
	}
	attempts := filepath.Join(dir, "attempts")
	_ = os.MkdirAll(attempts, 0755)
	f, err := os.OpenFile(filepath.Join(attempts, cfg.AttemptID+".log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err == nil {
		fmt.Fprintf(f, "attempt_id=%s proxy_accept client=%s upstream=%s\n", cfg.AttemptID, client.RemoteAddr().String(), cfg.Upstream)
		_ = f.Sync()
	}
	upstream, err := net.DialTimeout("tcp", cfg.Upstream, 5*time.Second)
	if err != nil {
		if f != nil {
			fmt.Fprintf(f, "attempt_id=%s proxy_connect_error=%v\n", cfg.AttemptID, err)
			f.Close()
		}
		return
	}
	defer upstream.Close()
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
	if f != nil {
		fmt.Fprintf(f, "attempt_id=%s proxy_close\n", cfg.AttemptID)
		f.Close()
	}
}

func main() {
	dir := os.Getenv("CONFIG_DIR")
	if dir == "" {
		dir = "/config"
	}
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
		go handle(conn, dir)
	}
}
