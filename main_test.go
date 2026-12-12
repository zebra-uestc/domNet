package main

import (
	"context"
	"encoding/base64"
	"image"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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

func TestSrunBase64TwoByteTail(t *testing.T) {
	// The second sextet includes the high four bits of byte 2.  This vector
	// catches the truncation bug that made the final SRun info character differ
	// from the browser-generated HAR.
	if got, want := srunBase64(string([]byte{0x8d, 0x7c})), "kcv="; got != want {
		t.Fatalf("two-byte tail mismatch: got %q, want %q", got, want)
	}
}

func TestSrunHARInfoVector(t *testing.T) {
	info := `{"username":"test-user@cmcc","password":"test-pass","ip":"192.0.2.82","acid":"3","enc_ver":"srun_bx1"}`
	token := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	want := "yKbvcDvICkZ4MNYuflZc/C23L+GXGBfFuq61Tw5YoIoHzy40cRX2WrnB8vWSsa1Ts7u1vOsFvMVKxqch/NYQH1cT8Ze6L8jzhvc++gDGAWEuI1yOA/jKgiCAIhIZz+Sz+ofEjSru8eyN/dxq"
	if got := srunBase64(xencode(info, token)); got != want {
		t.Fatalf("HAR info payload mismatch: got %s, want %s", got, want)
	}
}

func TestMobileLoginCredentialsFallback(t *testing.T) {
	user, password := mobileLoginCredentials(Config{CampusUsername: "test-user", CampusPassword: "p"})
	if user != "test-user@cmcc" || password != "p" {
		t.Fatalf("unexpected fallback credentials: user=%q password=%q", user, password)
	}
	user, password = mobileLoginCredentials(Config{
		CampusUsername:      "campus",
		CampusPassword:      "campus-pass",
		MobileLoginUsername: "login@custom",
		MobileLoginPassword: "login-pass",
	})
	if user != "login@custom" || password != "login-pass" {
		t.Fatalf("explicit SRun credentials were not preferred: user=%q password=%q", user, password)
	}
}

func TestCampusLoginCredentials(t *testing.T) {
	user, password := mobileLoginCredentials(Config{
		AuthMode: "campus", CampusUsername: " campus-user ", CampusPassword: "campus-pass",
		MobileLoginUsername: "mobile@cmcc", MobileLoginPassword: "mobile-pass",
	})
	if user != "campus-user" || password != "campus-pass" {
		t.Fatal("campus mode must use the bare campus account without a carrier suffix")
	}
}

func TestCampusConfig(t *testing.T) {
	t.Setenv("DOMNET_AUTH_MODE", "campus")
	t.Setenv("DOMNET_CAMPUS_USERNAME", "campus-user")
	t.Setenv("DOMNET_CAMPUS_PASSWORD", "campus-pass")
	t.Setenv("DOMNET_MOBILE_USERNAME", "")
	t.Setenv("DOMNET_MOBILE_PASSWORD", "")
	path := filepath.Join(t.TempDir(), "missing.json")
	if c, err := loadConfig(path); err != nil || c.AuthMode != "campus" {
		t.Fatalf("campus mode should not require carrier credentials: %v", err)
	}
	t.Setenv("DOMNET_CAMPUS_PASSWORD", "")
	if _, err := loadConfig(path); err == nil {
		t.Fatal("campus mode must require its own password")
	}
	t.Setenv("DOMNET_AUTH_MODE", "unknown")
	if _, err := loadConfig(path); err == nil {
		t.Fatal("invalid authentication mode must be rejected")
	}
}

func TestCampusOnceVerifiesSession(t *testing.T) {
	for _, tc := range []struct {
		name, response     string
		onlineAt, wantExit int
	}{
		{"delayed online", `{"error":"ok","suc_msg":"login_ok"}`, 3, 0},
		{"accepted but offline", `{"error":"ok","suc_msg":"login_ok"}`, 0, 1},
		{"campus error never starts binding", `{"error":"login_error","ecode":"E2555"}`, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var checks, logins atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				switch r.URL.Path {
				case "/cgi-bin/rad_user_info":
					n := checks.Add(1)
					if tc.onlineAt > 0 && int(n) >= tc.onlineAt {
						_, _ = w.Write([]byte(`domnet({"error":"ok","user_name":"campus-user","online_ip":"192.0.2.82"})`))
					} else {
						_, _ = w.Write([]byte(`domnet({"error":"not_online_error"})`))
					}
				case "/srun_portal_pc":
					if q.Get("ac_id") != "1" {
						t.Error("wrong campus AC ID")
					}
					_, _ = w.Write([]byte(`var CONFIG = {ip: "192.0.2.82"};`))
				case "/cgi-bin/get_challenge":
					if q.Get("username") != "campus-user" || q.Get("ip") != "192.0.2.82" {
						t.Error("challenge must use the campus account and portal client IP")
					}
					_, _ = w.Write([]byte(`jQuery_domnet({"challenge":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"})`))
				case "/cgi-bin/srun_portal":
					logins.Add(1)
					if q.Get("action") != "login" || q.Get("username") != "campus-user" || q.Get("ac_id") != "1" || q.Get("ip") != "192.0.2.82" || !strings.HasPrefix(q.Get("info"), "{SRBX1}") || !strings.HasPrefix(q.Get("password"), "{MD5}") {
						t.Error("incorrect campus login parameters")
					}
					_, _ = w.Write([]byte("jQuery_domnet(" + tc.response + ")"))
				default:
					t.Error("campus authentication must never call the carrier self-service routes")
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			c := defaultConfig()
			c.AuthMode, c.Interface = "campus", "lo"
			c.CampusUsername, c.CampusPassword = "campus-user", "campus-pass"
			c.MobileAuthURL, c.MobileACID = server.URL, "1"
			c.CampusAuthURL = server.URL
			c.ProbeURL = server.URL + "/cgi-bin/rad_user_info"
			if got := run(context.Background(), c, true); got != tc.wantExit {
				t.Fatalf("once exit = %d, want %d", got, tc.wantExit)
			}
			if logins.Load() != 1 {
				t.Fatal("expected exactly one login attempt")
			}
		})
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
	t.Setenv("DOMNET_LOG_LEVEL", "debug")
	path := filepath.Join(t.TempDir(), "not-created.json")
	c, err := loadConfig(path)
	if err != nil {
		t.Fatalf("environment-only config should load: %v", err)
	}
	if c.Interface != "eno1" || c.SourceIP != "" || c.ProbeInterval != 12.5 || c.BindingOnAuthFailure || c.LogLevel != "debug" || c.CaptchaOCRRetries != defaultCaptchaOCRRetries {
		t.Fatalf("unexpected environment config: %+v", c)
	}
}

func TestLoadConfigOCRRetryLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	data := []byte(`{"interface":"eno1","probe_url":"http://probe.invalid/","mobile_auth_url":"http://10.253.0.235","mobile_username":"u@cmccgx","mobile_password":"p","captcha_ocr_retries":21}`)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Fatal("retry count above maximum should fail configuration")
	}
}

func TestParseLogLevel(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  logLevel
	}{
		{"error", logError}, {"WARN", logWarn}, {"info", logInfo}, {"debug", logDebug}, {"", logInfo},
	} {
		got, err := parseLogLevel(tc.input)
		if err != nil || got != tc.want {
			t.Fatalf("parseLogLevel(%q)=%v,%v; want %v", tc.input, got, err, tc.want)
		}
	}
	if _, err := parseLogLevel("verbose"); err == nil {
		t.Fatal("invalid log level should fail")
	}
}

func TestDebugBodyRedactsSecrets(t *testing.T) {
	got := debugBody([]byte(`{"username":"alice","password":"secret value","token":"abc","ok":true}`))
	for _, forbidden := range []string{"alice", "secret", "value", "abc"} {
		if strings.Contains(got, forbidden) {
			t.Fatalf("debug body leaked %q: %s", forbidden, got)
		}
	}
	if !strings.Contains(got, "<redacted>") {
		t.Fatalf("debug body did not redact fields: %s", got)
	}
}

func TestParseRadUserInfo(t *testing.T) {
	if online, detail := parseRadUserInfo([]byte("not_online_error")); online || detail != "not_online_error" {
		t.Fatalf("offline marker: online=%t detail=%q", online, detail)
	}
	jsonp := `jQuery123({"error":"ok","user_name":"u","online_ip":"192.0.2.82","online_device_total":"1"})`
	if online, detail := parseRadUserInfo([]byte(jsonp)); !online || detail != "rad_user_info online" {
		t.Fatalf("JSONP online: online=%t detail=%q", online, detail)
	}
	csv := `test-user,1788383454,1788383088,0,0,0,53826756433,172733,192.0.2.82,0,,0,0,0,0,0,0,0,0,0,0,1.01.20250909`
	if online, _ := parseRadUserInfo([]byte(csv)); !online {
		t.Fatal("CSV online record should be recognized")
	}
	if online, _ := parseRadUserInfo([]byte(`{"error":"login_error"}`)); online {
		t.Fatal("unknown JSON status must not be online")
	}
}

func TestRadUserInfoURL(t *testing.T) {
	c := Config{SourceIP: "192.0.2.82"}
	got := radUserInfoURL("http://10.253.0.235/cgi-bin/rad_user_info?foo=bar", c)
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("callback") != "domnet" || q.Get("ip") != c.SourceIP || q.Get("_") == "" || q.Get("foo") != "bar" {
		t.Fatalf("unexpected status query: %v", q)
	}
	withoutIP, err := url.Parse(radUserInfoURL("http://10.253.0.235/cgi-bin/rad_user_info", Config{}))
	if err != nil {
		t.Fatal(err)
	}
	if withoutIP.Query().Get("ip") != "" {
		t.Fatalf("dynamic source should not guess an SRun IP: %v", withoutIP.Query())
	}
}

func TestUnboundAuthError(t *testing.T) {
	for _, message := range []string{
		"用户未绑定运营商",
		"carrier not bound",
		"unbound",
		"E2555",
		"E2901: (Third party -101)User name or password is empty.",
		"请绑定运营商账号之后再进行认证操作",
	} {
		if !isUnboundAuthError(message) {
			t.Fatalf("expected unbound marker for %q", message)
		}
	}
	for _, message := range []string{
		"Authentication fail",
		"密码错误",
		"network timeout",
		"账号已绑定",
		// This text without the SRun third-party -101 code can be a genuine
		// bad-credentials response and must not trigger CAPTCHA binding.
		"User name or password is empty",
	} {
		if isUnboundAuthError(message) {
			t.Fatalf("unexpected unbound marker for %q", message)
		}
	}
	if !isGenericAuthenticationFailure("Authentication fail") || isGenericAuthenticationFailure("密码错误") {
		t.Fatal("generic authentication failure matching is incorrect")
	}
}

func TestUnboundAuthErrorFromSrunResponse(t *testing.T) {
	// The current portal returns this JSONP payload for an account that has no
	// carrier binding; the browser's lang.js translates the error to the
	// “请绑定运营商账号之后再进行认证操作” message.
	body := `domnet({"ecode":"E2901","error":"login_error","error_msg":"E2901: (Third party -101)User name or password is empty.","res":"login_error"})`
	message := field(body, "error_msg")
	if message == "" || !isUnboundAuthError(message) {
		t.Fatalf("SRun unbound response was not recognized: message=%q", message)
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

type sequenceCaptchaEngine struct {
	results []string
	calls   int
}

func (e *sequenceCaptchaEngine) Classification(image.Image) (string, error) {
	e.calls++
	if len(e.results) == 0 {
		return "", nil
	}
	result := e.results[0]
	e.results = e.results[1:]
	return result, nil
}

func (e *sequenceCaptchaEngine) Destroy() {}

func TestCampusAuthenticateRetriesUnreadableCaptcha(t *testing.T) {
	// This is a deliberately small valid PNG; the fake OCR engine below lets
	// the test exercise the refresh/retry control flow without requiring ONNX.
	png, err := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")
	if err != nil {
		t.Fatal(err)
	}
	const page = `<input type="hidden" name="_csrf-8800" value="csrf-x"><input type="hidden" id="public" value="-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCx8kW9LHA7s4dOn9Cx47fVVF/H
LYTk2+8KMhaSu9heNrIY6uc1tH3V4piXrBkt/CXyoaMokoOmTGmSytnLDQvDDqFq
YJf/yehu7pgUtjHSGEYkZU4vIkWZKHbIPtIuL+dY0jdLCI1H4I0ebehu7TAb5F01
5brrsSL/J43eN9k9PwIDAQAB
-----END PUBLIC KEY-----"><img id="loginform-verifycode-image" src="/site/captcha?v=initial">`

	pageRequests, refreshRequests, captchaRequests, validateRequests := 0, 0, 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/":
			pageRequests++
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(page))
		case r.Method == http.MethodGet && r.URL.Path == "/site/captcha" && r.URL.Query().Get("refresh") == "1":
			refreshRequests++
			_, _ = w.Write([]byte(`{"url":"/site/captcha?v=refreshed"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/site/captcha":
			captchaRequests++
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(png)
		case r.Method == http.MethodPost && r.URL.Path == "/site/validate-user":
			validateRequests++
			_, _ = w.Write([]byte(`{"success":true}`))
		case r.Method == http.MethodPost && r.URL.Path == "/":
			w.Header().Set("Location", "/dashboard")
			w.WriteHeader(http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	engine := &sequenceCaptchaEngine{results: []string{"", "", "1234"}}
	client := server.Client()
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	s := &campusSession{
		c: Config{
			CampusAuthURL:     server.URL,
			CampusUsername:    "campus",
			CampusPassword:    "password",
			CaptchaOCRRuntime: "test-runtime",
			CaptchaOCRModel:   "test-model",
			CaptchaOCRDict:    "test-dict",
		},
		base:   server.URL,
		client: client,
		ocr:    engine,
	}
	if err := s.authenticate(context.Background()); err != nil {
		t.Fatalf("authenticate should succeed after refreshing CAPTCHA: %v", err)
	}
	if engine.calls != 3 || pageRequests != 3 || refreshRequests != 3 || captchaRequests != 3 || validateRequests != 1 {
		t.Fatalf("unexpected retry sequence: OCR=%d page=%d refresh=%d captcha=%d validate=%d", engine.calls, pageRequests, refreshRequests, captchaRequests, validateRequests)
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
