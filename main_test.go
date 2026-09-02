package main

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSrunXEncodeVector(t *testing.T) {
	info := `{"username":"u","password":"p","ip":"1.2.3.4","acid":"3","enc_ver":"srun_bx1"}`
	got := srunBase64(xencode(info, "abc"))
	want := "U76z9x6rrrYSQM37x9WhS/UCyZEO3WGzirHB92zl/8e2mJUEfVREGogO14imPuVkFNCs5epiiGGUHA6JJdJ5FAg4iITvWgdU95LYQ/Mc358HogZx"
	if got != want {
		t.Fatalf("xencode mismatch: got %s, want %s", got, want)
	}
}

func TestParseCarriersPage(t *testing.T) {
	unbound := `<tr data-key="12"><td data-col-seq="1">移动</td><td data-col-seq="3">--</td><td><button>绑定</button></td></tr>`
	state, msg := parseCarriersPage([]byte(unbound))
	if state != BindingUnbound || msg == "" {
		t.Fatalf("unbound parse: state=%v msg=%q", state, msg)
	}
	bound := `<tr data-key="12"><td data-col-seq="1">移动</td><td data-col-seq="3">TEST00000000000@****gx</td><td><a href="/carriers/update?id=12">解绑</a></td></tr>`
	state, msg = parseCarriersPage([]byte(bound))
	if state != BindingBound || msg != "mobile carrier bound to TEST00000000000@****gx" {
		t.Fatalf("bound parse: state=%v msg=%q", state, msg)
	}
	state, _ = parseCarriersPage([]byte(`<tr data-key="12"><td data-col-seq="3">u@cmccgx</td></tr>`))
	if state != BindingBound {
		t.Fatal("bound account should be recognized even without an action link")
	}
}

func TestMobileBindingMatches(t *testing.T) {
	if !mobileBindingMatches("TEST00000000000@****gx", "TEST00000000000@cmccgx") {
		t.Fatal("masked mobile account should match")
	}
	if mobileBindingMatches("TEST00000000000@****un", "TEST00000000000@cmccgx") {
		t.Fatal("different masked suffix should not match")
	}
	if mobileBindingMatches("u@x", "u@x") {
		t.Fatal("a one-character carrier suffix must not panic or match")
	}
}

func TestLoadConfigAllowsDynamicSourceIP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	data := []byte(`{"interface":"eno1","source_ip":"","probe_url":"http://probe.invalid/","mobile_auth_url":"http://10.253.0.235","mobile_username":"u@cmccgx","mobile_password":"p"}`)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(path)
	if err != nil {
		t.Fatalf("empty source_ip should be accepted: %v", err)
	}
	if c.SourceIP != "" || c.Interface != "eno1" {
		t.Fatalf("unexpected network config: source_ip=%q interface=%q", c.SourceIP, c.Interface)
	}
}

func TestLoadConfigEnvironmentOnly(t *testing.T) {
	t.Setenv("DOMNET_INTERFACE", "eno1")
	t.Setenv("DOMNET_SOURCE_IP", "")
	t.Setenv("DOMNET_MOBILE_USERNAME", "u@cmccgx")
	t.Setenv("DOMNET_MOBILE_PASSWORD", "p")
	t.Setenv("DOMNET_PROBE_INTERVAL", "12.5")
	t.Setenv("DOMNET_BINDING_ON_AUTH_FAILURE", "false")
	path := filepath.Join(t.TempDir(), "not-created.json")
	c, err := loadConfig(path)
	if err != nil {
		t.Fatalf("environment-only config should load: %v", err)
	}
	if c.Interface != "eno1" || c.SourceIP != "" || c.ProbeInterval != 12.5 || c.BindingOnAuthFailure {
		t.Fatalf("unexpected environment config: %+v", c)
	}
}

func TestUnboundAuthError(t *testing.T) {
	for _, message := range []string{"用户未绑定运营商", "carrier not bound", "unbound"} {
		if !isUnboundAuthError(message) {
			t.Fatalf("expected unbound marker for %q", message)
		}
	}
	for _, message := range []string{"Authentication fail", "密码错误", "network timeout", "账号已绑定"} {
		if isUnboundAuthError(message) {
			t.Fatalf("unexpected unbound marker for %q", message)
		}
	}
	if !isGenericAuthenticationFailure("Authentication fail") || isGenericAuthenticationFailure("密码错误") {
		t.Fatal("generic authentication failure matching is incorrect")
	}
}

func TestCaptchaHelpers(t *testing.T) {
	if got, err := normalizeCaptchaCode(" 61Gi "); err != nil || got != "6161" {
		t.Fatalf("normalize OCR: got=%q err=%v", got, err)
	}
	if got, err := normalizeCaptchaCode("2 6-3 8"); err != nil || got != "2638" {
		t.Fatalf("normalize separated OCR: got=%q err=%v", got, err)
	}
	if captchaHash("2638") != 810 {
		t.Fatalf("captcha hash mismatch: got %d", captchaHash("2638"))
	}
	path, hash := parseCaptchaRefresh([]byte(`{"hash1":787,"hash2":787,"url":"/site/captcha?v=x"}`))
	if path != "/site/captcha?v=x" || hash != 787 {
		t.Fatalf("captcha refresh parse: path=%q hash=%d", path, hash)
	}
}

func TestParseCampusLoginPage(t *testing.T) {
	page := []byte(`<meta name="csrf-token" content="csrf-x"><input type="hidden" name="_csrf-8800" value="csrf-x"><input type="hidden" id="public" value="-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCx8kW9LHA7s4dOn9Cx47fVVF/H
LYTk2+8KMhaSu9heNrIY6uc1tH3V4piXrBkt/CXyoaMokoOmTGmSytnLDQvDDqFq
YJf/yehu7pgUtjHSGEYkZU4vIkWZKHbIPtIuL+dY0jdLCI1H4I0ebehu7TAb5F01
5brrsSL/J43eN9k9PwIDAQAB
-----END PUBLIC KEY-----"><img id="loginform-verifycode-image" src="/site/captcha?v=x">`)
	csrf, publicKey, captcha, err := parseCampusLoginPage(page)
	if err != nil || csrf != "csrf-x" || captcha != "/site/captcha?v=x" {
		t.Fatalf("parse login page: csrf=%q captcha=%q err=%v", csrf, captcha, err)
	}
	if _, err := parseRSAPublicKey(publicKey); err != nil {
		t.Fatalf("parse public key: %v", err)
	}
}

func TestParseCampusLoginPageCaptchaAttributeOrder(t *testing.T) {
	page := []byte(`<input name="_csrf-8800" value="csrf-x"><input id="public" value="-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCx8kW9LHA7s4dOn9Cx47fVVF/H
LYTk2+8KMhaSu9heNrIY6uc1tH3V4piXrBkt/CXyoaMokoOmTGmSytnLDQvDDqFq
YJf/yehu7pgUtjHSGEYkZU4vIkWZKHbIPtIuL+dY0jdLCI1H4I0ebehu7TAb5F01
5brrsSL/J43eN9k9PwIDAQAB
-----END PUBLIC KEY-----"><img src="/site/captcha?v=x" id="loginform-verifycode-image">`)
	_, _, captcha, err := parseCampusLoginPage(page)
	if err != nil || captcha != "/site/captcha?v=x" {
		t.Fatalf("parse reversed captcha attrs: captcha=%q err=%v", captcha, err)
	}
}

func TestRecognizeCaptchaCommand(t *testing.T) {
	tmp := t.TempDir()
	cmdPath := filepath.Join(tmp, "ocr.sh")
	if err := os.WriteFile(cmdPath, []byte("#!/bin/sh\nprintf 8420\n"), 0700); err != nil {
		t.Fatal(err)
	}
	// A tiny valid PNG keeps image validation in the same path as production.
	png, err := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")
	if err != nil {
		t.Fatal(err)
	}
	got, err := recognizeCaptcha(context.Background(), png, cmdPath+" {image}", time.Second)
	if err != nil || got != "8420" {
		t.Fatalf("OCR command: got=%q err=%v", got, err)
	}
}

func TestPollMobileValidation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("phone") != "u@cmccgx" || q.Get("pass") != "p" || q.Get("pid") != "12" || q.Get("index") != "0" {
			t.Errorf("unexpected polling query: %v", q)
		}
		_, _ = w.Write([]byte("succeed"))
	}))
	defer server.Close()
	s := &campusSession{base: server.URL, client: server.Client(), c: Config{MobileUsername: "u@cmccgx", MobilePassword: "p"}}
	if err := s.pollMobileValidation(context.Background(), 0); err != nil {
		t.Fatalf("poll validation: %v", err)
	}
}
