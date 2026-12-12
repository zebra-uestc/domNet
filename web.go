package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

//go:embed web/*
var webFiles embed.FS

const sessionCookie = "domnet_session"
const sessionLifetime = 12 * time.Hour

type webServer struct {
	monitor      *monitor
	passwordHash [32]byte
	mu           sync.Mutex
	sessions     map[[32]byte]time.Time
	failures     int
	window       time.Time
}

func adminPassword(dir, configured string) (string, error) {
	if configured != "" {
		if len(configured) < 12 {
			return "", errors.New("DOMNET_WEB_PASSWORD 至少需要 12 个字符")
		}
		return configured, nil
	}
	path := filepath.Join(dir, "web-password")
	data, err := os.ReadFile(path)
	if err == nil {
		password := strings.TrimSpace(string(data))
		if len(password) < 12 {
			return "", errors.New("web-password 文件内容无效")
		}
		if err = os.Chmod(path, 0600); err != nil {
			return "", err
		}
		return password, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	var b [24]byte
	if _, err = rand.Read(b[:]); err != nil {
		return "", err
	}
	password := base64.RawURLEncoding.EncodeToString(b[:])
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	_, writeErr := f.WriteString(password + "\n")
	closeErr := f.Close()
	if writeErr != nil {
		return "", writeErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	return password, nil
}

func newWebServer(m *monitor, password string) *webServer {
	return &webServer{monitor: m, passwordHash: sha256.Sum256([]byte(password)), sessions: map[[32]byte]time.Time{}}
}

func jsonResponse(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func apiError(w http.ResponseWriter, status int, message string) {
	jsonResponse(w, status, map[string]string{"error": message})
}

func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != "application/json" {
		apiError(w, 415, "请求必须是 JSON")
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		apiError(w, 400, "请求格式无效")
		return false
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		apiError(w, 400, "请求格式无效")
		return false
	}
	return true
}

func (s *webServer) authorized(r *http.Request) bool {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return false
	}
	key := sha256.Sum256([]byte(cookie.Value))
	s.mu.Lock()
	defer s.mu.Unlock()
	expires, ok := s.sessions[key]
	if !ok {
		return false
	}
	if time.Now().After(expires) {
		delete(s.sessions, key)
		return false
	}
	return true
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: value, Path: "/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode, MaxAge: age})
}

func (s *webServer) login(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Password string `json:"password"`
	}
	if !decodeBody(w, r, &input) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if now.Sub(s.window) >= time.Minute {
		s.window = now
		s.failures = 0
	}
	if s.failures >= 6 {
		w.Header().Set("Retry-After", "60")
		apiError(w, 429, "尝试次数过多，请一分钟后再试")
		return
	}
	provided := sha256.Sum256([]byte(input.Password))
	if subtle.ConstantTimeCompare(provided[:], s.passwordHash[:]) != 1 {
		s.failures++
		apiError(w, 401, "管理密码错误")
		return
	}
	for key, expiry := range s.sessions {
		if now.After(expiry) {
			delete(s.sessions, key)
		}
	}
	if len(s.sessions) >= 32 {
		apiError(w, 429, "管理会话过多，请退出其他会话")
		return
	}
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		apiError(w, 500, "无法创建管理会话")
		return
	}
	token := base64.RawURLEncoding.EncodeToString(b[:])
	s.sessions[sha256.Sum256([]byte(token))] = now.Add(sessionLifetime)
	s.failures = 0
	setSessionCookie(w, r, token, int(sessionLifetime.Seconds()))
	jsonResponse(w, 200, map[string]bool{"ok": true})
}

func (s *webServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		if r.Method != "GET" && r.Method != "HEAD" {
			w.WriteHeader(405)
			return
		}
		name := map[string]string{"/": "index.html", "/app.js": "app.js", "/style.css": "style.css"}[r.URL.Path]
		if name == "" {
			http.NotFound(w, r)
			return
		}
		data, err := webFiles.ReadFile("web/" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", map[string]string{"index.html": "text/html; charset=utf-8", "app.js": "text/javascript; charset=utf-8", "style.css": "text/css; charset=utf-8"}[name])
		if r.Method != "HEAD" {
			_, _ = w.Write(data)
		}
		return
	}
	// A custom header plus exact Origin verification prevents cross-site forms
	// and scripts from changing credentials. No CORS permissions are granted.
	if r.Method != "GET" {
		if r.Header.Get("X-Domnet-Request") != "1" {
			apiError(w, 403, "请求来源无效")
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			u, err := url.Parse(origin)
			if err != nil || u.Host != r.Host || (u.Scheme != "http" && u.Scheme != "https") {
				apiError(w, 403, "请求来源无效")
				return
			}
		}
	}
	if r.URL.Path == "/api/login" && r.Method == "POST" {
		s.login(w, r)
		return
	}
	if !s.authorized(r) {
		apiError(w, 401, "请先登录管理页面")
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /api/status":
		jsonResponse(w, 200, s.monitor.snapshot())
	case "GET /api/logs":
		jsonResponse(w, 200, s.monitor.logs())
	case "PUT /api/config":
		var p configPatch
		if !decodeBody(w, r, &p) {
			return
		}
		if err := s.monitor.update(p); err != nil {
			apiError(w, 400, err.Error())
			return
		}
		jsonResponse(w, 200, s.monitor.snapshot().Config)
	case "DELETE /api/config":
		if err := s.monitor.reset(); err != nil {
			apiError(w, 400, err.Error())
			return
		}
		jsonResponse(w, 200, s.monitor.snapshot().Config)
	case "POST /api/check", "POST /api/authenticate":
		kind := "check"
		if r.URL.Path == "/api/authenticate" {
			kind = "login"
		}
		if !s.monitor.enqueue(kind) {
			apiError(w, 409, "已有操作正在进行，请稍后再试")
			return
		}
		jsonResponse(w, 202, map[string]bool{"queued": true})
	case "POST /api/logout":
		cookie, _ := r.Cookie(sessionCookie)
		s.mu.Lock()
		delete(s.sessions, sha256.Sum256([]byte(cookie.Value)))
		s.mu.Unlock()
		setSessionCookie(w, r, "", -1)
		jsonResponse(w, 200, map[string]bool{"ok": true})
	default:
		apiError(w, 404, "接口不存在")
	}
}
