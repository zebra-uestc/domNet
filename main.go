// domnet monitors the wired campus SRun portal at 10.253.0.237.
// Build on Linux with CGO_ENABLED=0 go build -trimpath -o domnet .
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

func main() { os.Exit(mainCode()) }

func mainCode() int {
	envFile := flag.String("env-file", ".env", "initial dotenv file (process environment takes precedence)")
	dataFlag := flag.String("data-dir", "", "persistent state directory (default: DOMNET_DATA_DIR or ./data)")
	listenFlag := flag.String("listen", "", "WebUI address (default: DOMNET_WEB_LISTEN or 127.0.0.1:8080)")
	once := flag.Bool("once", false, "run one check/authentication cycle without WebUI")
	flag.Parse()
	file, err := readEnvFile(*envFile)
	if err != nil {
		log.Print(err)
		return 2
	}
	lookup := envLookup(file)
	dataDir := *dataFlag
	if dataDir == "" {
		dataDir, _ = lookup("DOMNET_DATA_DIR")
	}
	if dataDir == "" {
		dataDir = "data"
	}
	dataDir, err = filepath.Abs(dataDir)
	if err != nil {
		log.Print(err)
		return 2
	}
	if err = os.MkdirAll(dataDir, 0700); err != nil {
		log.Print(err)
		return 2
	}
	if err = os.Chmod(dataDir, 0700); err != nil {
		log.Print(err)
		return 2
	}
	lock, err := os.OpenFile(filepath.Join(dataDir, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		log.Print(err)
		return 2
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		log.Print("数据目录正被另一个 domnet 进程使用")
		return 2
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	seed, err := configFromEnv(lookup)
	if err != nil {
		log.Print(err)
		return 2
	}
	m, err := newMonitor(dataDir, seed, srunClient{})
	if err != nil {
		log.Print(err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *once {
		m.cycle(ctx, "auto")
		snapshot := m.snapshot()
		log.Printf("wired %s: %s (%s)", snapshot.Config.Interface, snapshot.Status.State, snapshot.Status.Message)
		if !snapshot.Status.Online {
			return 1
		}
		return 0
	}
	listen := *listenFlag
	if listen == "" {
		listen, _ = lookup("DOMNET_WEB_LISTEN")
	}
	if listen == "" {
		listen = "127.0.0.1:8080"
	}
	configuredPassword, _ := lookup("DOMNET_WEB_PASSWORD")
	password, err := adminPassword(dataDir, configuredPassword)
	if err != nil {
		log.Print(err)
		return 2
	}
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		log.Print(err)
		return 2
	}
	server := &http.Server{Handler: newWebServer(m, password), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	log.Printf("WebUI: http://%s", listener.Addr())
	if configuredPassword == "" {
		log.Printf("管理密码保存在 %s（仅本机用户可读）", filepath.Join(dataDir, "web-password"))
	}
	log.Printf("持久化目录: %s", dataDir)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); m.run(ctx) }()
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()
	exitCode := 0
	select {
	case <-ctx.Done():
	case err := <-serveErr:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Print(fmt.Errorf("WebUI: %w", err))
			exitCode = 1
		}
		stop()
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = server.Shutdown(shutdown)
	wg.Wait()
	return exitCode
}
