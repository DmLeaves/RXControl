package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	addr := envOr("RXCONTROL_ADDR", "127.0.0.1:8080")
	dataDir := envOr("RXCONTROL_DATA_DIR", "data")
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return err
	}
	store, err := openStore(filepath.Join(dataDir, "rxcontrol.db"))
	if err != nil {
		return err
	}
	defer store.db.Close()
	if err := store.initAuth(); err != nil {
		return err
	}
	if len(os.Args) > 1 {
		return authCommand(store, os.Args[1:])
	}
	publicURL, err := panelPublicURL(os.Getenv("RXCONTROL_PUBLIC_URL"))
	if err != nil {
		return err
	}
	app := newApp(store, publicURL)
	app.clientIPHeader = strings.TrimSpace(os.Getenv("RXCONTROL_CLIENT_IP_HEADER"))
	if addr := os.Getenv("RXCONTROL_RELAY_ADDR"); addr != "" {
		relay, err := startRelay(store, dataDir, addr)
		if err != nil {
			return fmt.Errorf("启动中转订阅失败: %w", err)
		}
		app.relay = relay
		defer relay.close()
		if wgAddr := os.Getenv("RXCONTROL_WG_ADDR"); wgAddr != "" {
			if err := relay.startWireGuard(store, dataDir, wgAddr); err != nil {
				return fmt.Errorf("启动 WireGuard 失败: %w", err)
			}
		}
	}
	monitorContext, stopMonitor := context.WithCancel(context.Background())
	app.tagTester.ctx = monitorContext
	cleanupDone := make(chan struct{})
	go func() {
		defer close(cleanupDone)
		store.cleanExpiredRelays(monitorContext)
	}()
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		app.runHealthMonitor(monitorContext)
	}()
	exitIPDone := make(chan struct{})
	go func() {
		defer close(exitIPDone)
		app.runExitIPMonitor(monitorContext)
	}()
	defer func() {
		stopMonitor()
		<-monitorDone
		<-exitIPDone
		<-cleanupDone
	}()
	server := &http.Server{
		Addr: addr, Handler: app.routes(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second,
		WriteTimeout: 180 * time.Second, IdleTimeout: 45 * time.Second,
		MaxHeaderBytes: 32 << 10,
	}
	log.Printf("RXControl 正在监听 %s", addr)
	return server.ListenAndServe()
}

func authCommand(s *store, args []string) error {
	if len(args) != 1 {
		return errors.New("用法：rxcontrol [setup-code | auth-status | unlock-auth | reset-auth]")
	}
	ctx := context.Background()
	switch args[0] {
	case "setup-code", "auth-status":
	case "reset-auth":
		if err := s.resetAuth(ctx); err != nil {
			return err
		}
	case "unlock-auth":
		if err := s.unlockAuth(ctx); err != nil {
			return err
		}
		fmt.Println("登录入口已解锁")
		return nil
	default:
		return errors.New("用法：rxcontrol [setup-code | auth-status | unlock-auth | reset-auth]")
	}
	state, err := s.authState(ctx)
	if err != nil {
		return err
	}
	if args[0] == "auth-status" {
		binding, login := "未绑定", "可登录"
		if state.Fingerprint != "" {
			binding = "已绑定"
		}
		if state.locked() {
			login = "已锁定"
		}
		fmt.Printf("浏览器 %s\n登录入口 %s\n连续错误 %d/%d\n", binding, login, state.Failures, maxAuthFailures)
		return nil
	}
	if state.EnrollmentKey == "" {
		return errors.New("管理员浏览器已绑定，需要重新绑定时运行 rxcontrol reset-auth")
	}
	fmt.Println(state.EnrollmentKey)
	return nil
}

func envOr(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func panelPublicURL(input string) (string, error) {
	if strings.TrimSpace(input) == "" {
		return "", nil
	}
	u, err := url.Parse(strings.TrimSpace(input))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") {
		return "", errors.New("RXCONTROL_PUBLIC_URL 需要填写完整的 HTTP 或 HTTPS 站点地址")
	}
	return u.Scheme + "://" + u.Host, nil
}

func randomToken(size int) (string, error) {
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
