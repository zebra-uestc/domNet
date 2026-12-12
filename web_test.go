package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func webRequest(h http.Handler, method, path, body string, cookie *http.Cookie, origin string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://localhost"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Domnet-Request", "1")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func loginCookie(t *testing.T, h http.Handler) *http.Cookie {
	t.Helper()
	w := webRequest(h, "POST", "/api/login", `{"password":"admin-test-password"}`, nil, "http://localhost")
	if w.Code != 200 {
		t.Fatalf("login failed: %d %s", w.Code, w.Body.String())
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("missing private session cookie")
	}
	return cookies[0]
}

func TestWebLoginConfigAndLogout(t *testing.T) {
	m, err := newMonitor(t.TempDir(), testConfig(), &fakeAuth{})
	if err != nil {
		t.Fatal(err)
	}
	h := newWebServer(m, "admin-test-password")
	for _, path := range []string{"/api/status", "/api/logs"} {
		if w := webRequest(h, "GET", path, "", nil, ""); w.Code != 401 {
			t.Fatal("unauthenticated API access allowed")
		}
	}
	if w := webRequest(h, "POST", "/api/login", `{"password":"wrong"}`, nil, ""); w.Code != 401 {
		t.Fatal("wrong password accepted")
	}
	cookie := loginCookie(t, h)
	w := webRequest(h, "GET", "/api/status", "", cookie, "")
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	if strings.Contains(w.Body.String(), testConfig().Password) || strings.Contains(w.Body.String(), `"password":`) {
		t.Fatal("password leaked into status API")
	}
	updatedPassword := "replacement-campus-password"
	w = webRequest(h, "PUT", "/api/config", `{"username":"new-campus","password":"`+updatedPassword+`"}`, cookie, "http://localhost")
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if strings.Contains(w.Body.String(), updatedPassword) {
		t.Fatal("password echoed by config API")
	}
	if m.config.Username != "new-campus" || m.config.Password != updatedPassword {
		t.Fatal("API did not update credentials")
	}
	if w = webRequest(h, "PUT", "/api/config", `{"request_timeout":0}`, cookie, ""); w.Code != 400 {
		t.Fatal("invalid settings accepted")
	}
	if w = webRequest(h, "PUT", "/api/config", `{"unknown":true}`, cookie, ""); w.Code != 400 {
		t.Fatal("unknown fields accepted")
	}
	if w = webRequest(h, "PUT", "/api/config", `{"auto_auth":false} {}`, cookie, ""); w.Code != 400 {
		t.Fatal("trailing JSON accepted")
	}
	if w = webRequest(h, "GET", "/api/logs", "", cookie, ""); strings.Contains(w.Body.String(), updatedPassword) {
		t.Fatal("password leaked into logs")
	}
	if w = webRequest(h, "DELETE", "/api/config", "", cookie, ""); w.Code != 200 || m.override {
		t.Fatal("reset did not restore environment")
	}
	if w = webRequest(h, "POST", "/api/logout", "", cookie, ""); w.Code != 200 {
		t.Fatal("logout failed")
	}
	if w = webRequest(h, "GET", "/api/status", "", cookie, ""); w.Code != 401 {
		t.Fatal("logout did not invalidate session")
	}
}

func TestWebCSRFAndLoginRateLimit(t *testing.T) {
	m, _ := newMonitor(t.TempDir(), testConfig(), &fakeAuth{})
	h := newWebServer(m, "admin-test-password")
	cookie := loginCookie(t, h)
	w := webRequest(h, "PUT", "/api/config", `{"auto_auth":false}`, cookie, "http://attacker.invalid")
	if w.Code != 403 || !m.config.AutoAuth {
		t.Fatal("cross-origin mutation accepted")
	}
	r := httptest.NewRequest("POST", "http://localhost/api/authenticate", nil)
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("missing CSRF header accepted")
	}
	for i := 0; i < 6; i++ {
		w = webRequest(h, "POST", "/api/login", `{"password":"wrong"}`, nil, "")
		if w.Code != 401 {
			t.Fatal("unexpected login response")
		}
	}
	w = webRequest(h, "POST", "/api/login", `{"password":"admin-test-password"}`, nil, "")
	if w.Code != 429 {
		t.Fatal("login rate limit not enforced")
	}
}

func TestEmbeddedUIAndActions(t *testing.T) {
	m, _ := newMonitor(t.TempDir(), testConfig(), &fakeAuth{})
	h := newWebServer(m, "admin-test-password")
	for _, path := range []string{"/", "/app.js", "/style.css"} {
		w := webRequest(h, "GET", path, "", nil, "")
		if w.Code != 200 || w.Body.Len() == 0 || w.Header().Get("Content-Security-Policy") == "" {
			t.Fatal("embedded asset missing")
		}
	}
	for _, path := range []string{"/.env", "/data/settings.json", "/web.go"} {
		if w := webRequest(h, "GET", path, "", nil, ""); w.Code != 404 {
			t.Fatal("unexpected public file exposed")
		}
	}
	cookie := loginCookie(t, h)
	if w := webRequest(h, "POST", "/api/check", "", cookie, ""); w.Code != 202 {
		t.Fatal("check not queued")
	}
	if w := webRequest(h, "POST", "/api/authenticate", "", cookie, ""); w.Code != 409 {
		t.Fatal("duplicate action should conflict")
	}
	if kind := <-m.jobs; kind != "check" {
		t.Fatal("incorrect action")
	}
	if w := webRequest(h, "POST", "/api/authenticate", "", cookie, ""); w.Code != 202 {
		t.Fatal("authentication not queued")
	}
	if kind := <-m.jobs; kind != "login" {
		t.Fatal("incorrect authentication action")
	}
}

func TestAdminPasswordPersistence(t *testing.T) {
	dir := t.TempDir()
	first, err := adminPassword(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	second, err := adminPassword(dir, "")
	if err != nil || first != second || len(first) < 24 {
		t.Fatal("generated admin password must survive restart")
	}
	info, _ := os.Stat(filepath.Join(dir, "web-password"))
	if info.Mode().Perm() != 0600 {
		t.Fatal("admin password file must be private")
	}
	if got, err := adminPassword(dir, "explicit-admin-password"); err != nil || got != "explicit-admin-password" {
		t.Fatal("environment admin password must override file")
	}
	for _, password := range []string{"x", "short", "test@campus"} {
		got, err := adminPassword(dir, password)
		if err != nil || got != password {
			t.Fatal("nonempty configured passwords must be accepted regardless of length")
		}
		m, err := newMonitor(t.TempDir(), testConfig(), &fakeAuth{})
		if err != nil {
			t.Fatal(err)
		}
		h := newWebServer(m, got)
		body, _ := json.Marshal(map[string]string{"password": password})
		if w := webRequest(h, "POST", "/api/login", string(body), nil, ""); w.Code != 200 {
			t.Fatal("short configured password must work for WebUI login")
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "web-password"), []byte("x\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := adminPassword(dir, ""); err != nil || got != "x" {
		t.Fatal("short persisted password must be accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "web-password"), []byte("\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := adminPassword(dir, ""); err == nil {
		t.Fatal("empty persisted password must remain invalid")
	}
}

// Optional local fixture used for browser validation. It has no real credentials
// and never reaches a network authentication endpoint.
func TestBrowserFixture(t *testing.T) {
	if os.Getenv("DOMNET_BROWSER_FIXTURE") != "1" {
		t.Skip("manual browser fixture")
	}
	m, err := newMonitor(t.TempDir(), testConfig(), &fakeAuth{onlineAt: 1})
	if err != nil {
		t.Fatal(err)
	}
	m.status = Status{State: "online", Online: true, Message: "校园网已认证", Session: Session{Online: true, Username: "test-campus", IP: "192.0.2.82"}, LastCheck: nowString(), NextCheck: nowString()}
	m.mu.Lock()
	m.eventLocked("info", "认证成功，已复核有线在线会话")
	m.mu.Unlock()
	server := &http.Server{Addr: "127.0.0.1:18081", Handler: newWebServer(m, "admin-test-password")}
	fmt.Println("browser fixture listening on 127.0.0.1:18081")
	if err = server.ListenAndServe(); err != nil {
		t.Fatal(err)
	}
}

func TestAPIResponseIsJSON(t *testing.T) {
	m, _ := newMonitor(t.TempDir(), testConfig(), &fakeAuth{})
	h := newWebServer(m, "admin-test-password")
	cookie := loginCookie(t, h)
	w := webRequest(h, "GET", "/api/status", "", cookie, "")
	body, _ := io.ReadAll(w.Result().Body)
	var decoded map[string]any
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["portal"] != portalURL || decoded["ac_id"] != "1" {
		t.Fatal("unexpected portal")
	}
}
