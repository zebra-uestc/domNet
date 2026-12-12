// domnet keeps a wired UESTC SRun connection alive while the normal Internet
// connection may be provided by another interface (for example WLAN).
//
// The normal build has no CGO or OCR runtime dependency and is fully static:
//
//	CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o domnet .
//
// To include the optional Go DdddOCR backend (which loads ONNX Runtime
// dynamically), add the build tag:
//
//	CGO_ENABLED=0 go build -tags ddddocr -trimpath -ldflags='-s -w' -o domnet-ocr .
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"html"
	"image"
	_ "image/png"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const srunAlphabet = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA"

const (
	defaultCaptchaOCRRetries = 5
	maxCaptchaOCRRetries     = 20
)

// logLevel controls the amount of operational detail emitted by domnet. The
// default is info; debug is intentionally opt-in because request traces may
// include portal response data (which is redacted and truncated below).
type logLevel int

const (
	logError logLevel = iota
	logWarn
	logInfo
	logDebug
)

var activeLogLevel = logInfo

func parseLogLevel(value string) (logLevel, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "info":
		return logInfo, nil
	case "error", "err":
		return logError, nil
	case "warn", "warning":
		return logWarn, nil
	case "debug":
		return logDebug, nil
	default:
		return logInfo, fmt.Errorf("invalid log level %q (use error, warn, info or debug)", value)
	}
}

func setLogLevel(value string) error {
	level, err := parseLogLevel(value)
	if err != nil {
		return err
	}
	activeLogLevel = level
	return nil
}

func logAt(level logLevel, format string, args ...interface{}) {
	if level <= activeLogLevel {
		log.Printf(format, args...)
	}
}

func logErrorf(format string, args ...interface{}) { logAt(logError, format, args...) }
func logWarnf(format string, args ...interface{})  { logAt(logWarn, format, args...) }
func logInfof(format string, args ...interface{})  { logAt(logInfo, format, args...) }
func logDebugf(format string, args ...interface{}) { logAt(logDebug, format, args...) }

type Config struct {
	AuthMode          string  `json:"auth_mode"`
	Interface         string  `json:"interface"`
	SourceIP          string  `json:"source_ip"`
	ProbeURL          string  `json:"probe_url"`
	ProbeInterval     float64 `json:"probe_interval"`
	RequestTimeout    float64 `json:"request_timeout"`
	LoginCooldown     float64 `json:"login_cooldown"`
	CampusAuthURL     string  `json:"campus_auth_url"`
	CampusACID        string  `json:"campus_ac_id"`
	CampusUsername    string  `json:"campus_username"`
	CampusPassword    string  `json:"campus_password"`
	BindingCheckURL   string  `json:"binding_check_url"`
	BindingCookieFile string  `json:"binding_cookie_file"`
	BindingAutoRebind bool    `json:"binding_auto_rebind"`
	// Deprecated compatibility switch. Generic SRun failures are never enough
	// to enter the CAPTCHA-bearing self-service flow; explicit not-bound errors
	// are required regardless of this value.
	BindingOnAuthFailure bool   `json:"binding_on_auth_failure"`
	CaptchaOCRCommand    string `json:"captcha_ocr_command"`
	CaptchaOCRRuntime    string `json:"captcha_ocr_runtime"`
	CaptchaOCRModel      string `json:"captcha_ocr_model"`
	CaptchaOCRDict       string `json:"captcha_ocr_dict"`
	CaptchaOCRThreads    int    `json:"captcha_ocr_threads"`
	CaptchaOCRRetries    int    `json:"captcha_ocr_retries"`
	MobileAuthURL        string `json:"mobile_auth_url"`
	MobileACID           string `json:"mobile_ac_id"`
	MobileUsername       string `json:"mobile_username"`
	MobilePassword       string `json:"mobile_password"`
	// MobileLoginUsername/Password are the credentials accepted by the SRun
	// portal itself.  They are deliberately separate from MobileUsername and
	// MobilePassword, which are the carrier credentials used by the 8800
	// self-service binding form.  When omitted, the SRun credentials fall back
	// to campus_username/campus_password and the @cmcc domain below.
	MobileLoginUsername string `json:"mobile_login_username"`
	MobileLoginPassword string `json:"mobile_login_password"`
	MobileLoginDomain   string `json:"mobile_login_domain"`
	TLSInsecure         bool   `json:"tls_insecure"`
	LogLevel            string `json:"log_level"`
}

// Keep the field order used by the portal's JavaScript client. Although JSON
// object order is formally insignificant, this makes the encrypted payload
// byte-for-byte compatible with existing SRun clients.
type srunInfo struct {
	Username string `json:"username"`
	Password string `json:"password"`
	IP       string `json:"ip"`
	ACID     string `json:"acid"`
	EncVer   string `json:"enc_ver"`
}

func defaultConfig() Config {
	// The WAN address is normally assigned by DHCP.  Leaving SourceIP empty
	// lets the kernel choose the current address on Interface while the socket
	// is still pinned to that interface by SO_BINDTODEVICE.
	return Config{Interface: "eno1", SourceIP: "", ProbeURL: "http://10.253.0.235/cgi-bin/rad_user_info", ProbeInterval: 30, RequestTimeout: 8, LoginCooldown: 5, CampusAuthURL: "https://10.253.0.237:8800", CampusACID: "1", BindingCheckURL: "", BindingOnAuthFailure: false, CaptchaOCRRetries: defaultCaptchaOCRRetries, MobileAuthURL: "http://10.253.0.235", MobileACID: "3", TLSInsecure: true, LogLevel: "info"}
}

func applyEnvironment(c *Config) error {
	setString := func(name string, dst *string) {
		if value, ok := os.LookupEnv(name); ok {
			*dst = value
		}
	}
	setFloat := func(name string, dst *float64) error {
		value, ok := os.LookupEnv(name)
		if !ok {
			return nil
		}
		parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if err != nil {
			return fmt.Errorf("%s=%q is not a valid number", name, value)
		}
		*dst = parsed
		return nil
	}
	setInt := func(name string, dst *int) error {
		value, ok := os.LookupEnv(name)
		if !ok {
			return nil
		}
		parsed, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			return fmt.Errorf("%s=%q is not a valid integer", name, value)
		}
		*dst = parsed
		return nil
	}
	setBool := func(name string, dst *bool) error {
		value, ok := os.LookupEnv(name)
		if !ok {
			return nil
		}
		parsed, err := strconv.ParseBool(strings.TrimSpace(value))
		if err != nil {
			return fmt.Errorf("%s=%q is not a valid boolean (use true or false)", name, value)
		}
		*dst = parsed
		return nil
	}

	setString("DOMNET_AUTH_MODE", &c.AuthMode)
	setString("DOMNET_INTERFACE", &c.Interface)
	setString("DOMNET_SOURCE_IP", &c.SourceIP)
	setString("DOMNET_PROBE_URL", &c.ProbeURL)
	if err := setFloat("DOMNET_PROBE_INTERVAL", &c.ProbeInterval); err != nil {
		return err
	}
	if err := setFloat("DOMNET_REQUEST_TIMEOUT", &c.RequestTimeout); err != nil {
		return err
	}
	if err := setFloat("DOMNET_LOGIN_COOLDOWN", &c.LoginCooldown); err != nil {
		return err
	}
	setString("DOMNET_CAMPUS_AUTH_URL", &c.CampusAuthURL)
	setString("DOMNET_CAMPUS_AC_ID", &c.CampusACID)
	setString("DOMNET_CAMPUS_USERNAME", &c.CampusUsername)
	setString("DOMNET_CAMPUS_PASSWORD", &c.CampusPassword)
	setString("DOMNET_BINDING_CHECK_URL", &c.BindingCheckURL)
	setString("DOMNET_BINDING_COOKIE_FILE", &c.BindingCookieFile)
	if err := setBool("DOMNET_BINDING_AUTO_REBIND", &c.BindingAutoRebind); err != nil {
		return err
	}
	if err := setBool("DOMNET_BINDING_ON_AUTH_FAILURE", &c.BindingOnAuthFailure); err != nil {
		return err
	}
	setString("DOMNET_CAPTCHA_OCR_COMMAND", &c.CaptchaOCRCommand)
	setString("DOMNET_CAPTCHA_OCR_RUNTIME", &c.CaptchaOCRRuntime)
	setString("DOMNET_CAPTCHA_OCR_MODEL", &c.CaptchaOCRModel)
	setString("DOMNET_CAPTCHA_OCR_DICT", &c.CaptchaOCRDict)
	if err := setInt("DOMNET_CAPTCHA_OCR_THREADS", &c.CaptchaOCRThreads); err != nil {
		return err
	}
	if err := setInt("DOMNET_CAPTCHA_OCR_RETRIES", &c.CaptchaOCRRetries); err != nil {
		return err
	}
	setString("DOMNET_MOBILE_AUTH_URL", &c.MobileAuthURL)
	setString("DOMNET_MOBILE_AC_ID", &c.MobileACID)
	setString("DOMNET_MOBILE_USERNAME", &c.MobileUsername)
	setString("DOMNET_MOBILE_PASSWORD", &c.MobilePassword)
	setString("DOMNET_MOBILE_LOGIN_USERNAME", &c.MobileLoginUsername)
	setString("DOMNET_MOBILE_LOGIN_PASSWORD", &c.MobileLoginPassword)
	setString("DOMNET_MOBILE_LOGIN_DOMAIN", &c.MobileLoginDomain)
	if err := setBool("DOMNET_TLS_INSECURE", &c.TLSInsecure); err != nil {
		return err
	}
	setString("DOMNET_LOG_LEVEL", &c.LogLevel)
	return nil
}

func loadConfig(path string) (Config, error) {
	c := defaultConfig()
	b, err := os.ReadFile(path)
	if err != nil {
		// Compose deployments can provide the complete configuration through
		// DOMNET_* variables and deliberately omit a secrets-bearing JSON file.
		// Other filesystem errors still indicate a real configuration problem.
		if !os.IsNotExist(err) {
			return c, err
		}
	} else if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("invalid config: %w", err)
	}
	if err := applyEnvironment(&c); err != nil {
		return c, err
	}
	c.AuthMode = strings.ToLower(strings.TrimSpace(c.AuthMode))
	if c.AuthMode == "" {
		c.AuthMode = "mobile"
	}
	if c.AuthMode != "mobile" && c.AuthMode != "campus" {
		return c, errors.New("auth_mode must be mobile or campus")
	}
	if c.Interface == "" || c.ProbeURL == "" || c.MobileAuthURL == "" {
		return c, errors.New("interface, probe_url and mobile_auth_url are required")
	}
	if c.AuthMode == "campus" {
		if strings.TrimSpace(c.CampusUsername) == "" || c.CampusPassword == "" {
			return c, errors.New("campus mode requires campus_username and campus_password")
		}
	} else if c.MobileUsername == "" || c.MobilePassword == "" {
		return c, errors.New("mobile mode requires mobile_username and mobile_password")
	}
	if strings.TrimSpace(c.SourceIP) != "" && net.ParseIP(strings.TrimSpace(c.SourceIP)) == nil {
		return c, fmt.Errorf("source_ip %q is not a valid IP address", c.SourceIP)
	}
	if c.MobileACID == "" {
		c.MobileACID = "3"
	}
	if c.ProbeInterval <= 0 {
		c.ProbeInterval = 30
	}
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = 8
	}
	if c.LoginCooldown < 0 || math.IsNaN(c.LoginCooldown) {
		c.LoginCooldown = 5
	}
	if c.CaptchaOCRRetries <= 0 {
		c.CaptchaOCRRetries = defaultCaptchaOCRRetries
	}
	if c.CaptchaOCRRetries > maxCaptchaOCRRetries {
		return c, fmt.Errorf("captcha_ocr_retries=%d exceeds maximum %d", c.CaptchaOCRRetries, maxCaptchaOCRRetries)
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if _, err := parseLogLevel(c.LogLevel); err != nil {
		return c, err
	}
	return c, nil
}

// wiredTransport forces every connection through the selected Linux device
// and source address. This is required when the main routing table prefers WLAN.
func wiredTransport(c Config) *http.Transport {
	d := net.Dialer{Timeout: time.Duration(c.RequestTimeout * float64(time.Second)), KeepAlive: 30 * time.Second}
	if sourceIP := net.ParseIP(strings.TrimSpace(c.SourceIP)); sourceIP != nil {
		d.LocalAddr = &net.TCPAddr{IP: sourceIP}
	}
	d.Control = func(_, _ string, rc syscall.RawConn) error {
		var bindErr error
		err := rc.Control(func(fd uintptr) {
			bindErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, c.Interface)
		})
		if err != nil {
			return err
		}
		return bindErr
	}
	return &http.Transport{Proxy: nil, DialContext: d.DialContext, TLSClientConfig: &tls.Config{InsecureSkipVerify: c.TLSInsecure, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}
}

func newClient(c Config, follow bool) *http.Client {
	checkRedirect := func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	if follow {
		checkRedirect = nil
	}
	return &http.Client{Transport: wiredTransport(c), Timeout: time.Duration(c.RequestTimeout * float64(time.Second)), CheckRedirect: checkRedirect}
}

func getBody(ctx context.Context, client *http.Client, method, rawURL string, values url.Values) (int, http.Header, []byte, error) {
	return getBodyHeaders(ctx, client, method, rawURL, values, nil)
}

func debugURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "<invalid-url>"
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	// Query values commonly contain usernames, encrypted passwords and SRun
	// checksums. Keep only the origin/path in logs and never emit those values.
	return u.Scheme + "://" + u.Host + path
}

func debugBody(body []byte) string {
	text := strings.TrimSpace(string(body))
	if text == "" {
		return "<empty>"
	}
	// rad_user_info can return a legacy CSV record whose first column is the
	// campus username without a field name. Redact that column explicitly.
	if !strings.Contains(text, "{") && strings.Count(text, ",") >= 8 {
		fields := strings.Split(text, ",")
		fields[0] = "<redacted>"
		text = strings.Join(fields, ",")
	}
	// Avoid putting credentials or session tokens into debug logs while still
	// retaining enough of a response to diagnose portal/API changes.
	for _, key := range []string{"password", "passwd", "username", "user_name", "phone", "remember", "cookie", "token", "chksum", "checksum", "info"} {
		prefix := `(?i)([\"']?` + regexp.QuoteMeta(key) + `[\"']?\s*[:=]\s*)`
		quoted := regexp.MustCompile(prefix + `[\"'][^\"']*[\"']`)
		text = quoted.ReplaceAllString(text, `${1}"<redacted>"`)
		unquoted := regexp.MustCompile(prefix + `[^\"'&,)}\s]+`)
		text = unquoted.ReplaceAllString(text, `${1}<redacted>`)
	}
	text = strings.Join(strings.Fields(text), " ")
	const maxPreview = 240
	if len(text) > maxPreview {
		return text[:maxPreview] + "…"
	}
	return text
}

// getBodyHeaders is the common form-post helper.  Keeping header handling in
// one place is important for the Yii self-service site: it checks both the
// CSRF header and the Referer on AJAX requests.
func getBodyHeaders(ctx context.Context, client *http.Client, method, rawURL string, values url.Values, headers http.Header) (int, http.Header, []byte, error) {
	var body io.Reader
	if values != nil {
		body = strings.NewReader(values.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("User-Agent", "domnet/1.0 (Linux; wired keepalive)")
	for key, values := range headers {
		for _, value := range values {
			req.Header.Add(key, value)
		}
	}
	if values != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	logDebugf("HTTP request %s %s%s", method, debugURL(rawURL), func() string {
		if values == nil || len(values) == 0 {
			return ""
		}
		keys := make([]string, 0, len(values))
		for key := range values {
			keys = append(keys, key)
		}
		return " form_keys=" + strings.Join(keys, ",")
	}())
	resp, err := client.Do(req)
	if err != nil {
		logDebugf("HTTP response %s %s error=%s", method, debugURL(rawURL), debugBody([]byte(err.Error())))
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	logDebugf("HTTP response %s %s status=%d content_type=%q body=%s", method, debugURL(rawURL), resp.StatusCode, resp.Header.Get("Content-Type"), debugBody(b))
	return resp.StatusCode, resp.Header, b, err
}

func isRadUserInfoURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimRight(u.Path, "/"), "/cgi-bin/rad_user_info")
}

// radUserInfoURL mirrors the portal's AJAX request closely enough for both
// HTTP and HTTPS deployments. The endpoint also works without these query
// parameters, but callback/ip make its response deterministic on stricter
// versions of the SRun frontend. We only send an explicitly configured
// SourceIP: the interface's DHCP address is not necessarily the SRun client IP
// shown by the portal, and sending that guessed address can hide an online
// session. When SourceIP is empty the server infers the client from the
// connection, as with the plain curl form.
func radUserInfoURL(rawURL string, c Config) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	if q.Get("callback") == "" {
		q.Set("callback", "domnet")
	}
	if ip := strings.TrimSpace(c.SourceIP); ip != "" {
		q.Set("ip", ip)
	}
	q.Set("_", strconv.FormatInt(time.Now().UnixMilli(), 10))
	u.RawQuery = q.Encode()
	return u.String()
}

func parseRadUserInfo(body []byte) (bool, string) {
	text := strings.TrimSpace(strings.TrimPrefix(string(body), "\ufeff"))
	if text == "" {
		return false, "empty response"
	}
	if strings.Contains(strings.ToLower(text), "not_online_error") {
		return false, "not_online_error"
	}
	// Browser requests use JSONP: callback({...}). Unwrap the callback before
	// decoding while accepting a plain JSON object from the command-line form.
	jsonText := text
	if open := strings.IndexByte(text, '('); open >= 0 {
		if close := strings.LastIndexByte(text, ')'); close > open {
			jsonText = strings.TrimSpace(text[open+1 : close])
		}
	}
	var result struct {
		Error          string `json:"error"`
		UserName       string `json:"user_name"`
		OnlineIP       string `json:"online_ip"`
		OnlineDevice   string `json:"online_device_total"`
		BillingName    string `json:"billing_name"`
		OnlineDeviceIP string `json:"online_device_detail"`
	}
	if err := json.Unmarshal([]byte(jsonText), &result); err == nil {
		if strings.EqualFold(result.Error, "not_online_error") {
			return false, "not_online_error"
		}
		if strings.EqualFold(result.Error, "ok") || result.UserName != "" || net.ParseIP(result.OnlineIP) != nil || result.OnlineDevice != "" {
			return true, "rad_user_info online"
		}
		return false, "rad_user_info JSON status not recognized"
	}
	// The unauthenticated endpoint often returns the literal marker above;
	// authenticated requests made without JSONP return a comma-separated record.
	fields := strings.Split(text, ",")
	if len(fields) >= 9 && strings.TrimSpace(fields[0]) != "" {
		if ip := net.ParseIP(strings.TrimSpace(fields[8])); ip != nil {
			return true, "rad_user_info online"
		}
	}
	return false, "rad_user_info response not recognized"
}

func probe(c Config) (bool, string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(c.RequestTimeout*float64(time.Second)))
	defer cancel()
	probeURL := c.ProbeURL
	var headers http.Header
	if isRadUserInfoURL(probeURL) {
		probeURL = radUserInfoURL(probeURL, c)
		headers = make(http.Header)
		headers.Set("Accept", "text/javascript, application/javascript, application/json, */*; q=0.01")
		headers.Set("X-Requested-With", "XMLHttpRequest")
		referer := strings.TrimRight(c.MobileAuthURL, "/") + "/"
		if referer != "/" {
			headers.Set("Referer", referer)
		}
	}
	status, _, body, err := getBodyHeaders(ctx, newClient(c, false), http.MethodGet, probeURL, nil, headers)
	if err != nil {
		return false, err.Error()
	}
	if isRadUserInfoURL(c.ProbeURL) {
		if status < 200 || status >= 300 {
			return false, fmt.Sprintf("HTTP %d", status)
		}
		online, detail := parseRadUserInfo(body)
		logDebugf("rad_user_info state online=%t detail=%s", online, detail)
		return online, detail
	}
	if status == http.StatusNoContent || (status >= 200 && status < 300 && len(strings.TrimSpace(string(body))) == 0) {
		return true, fmt.Sprintf("HTTP %d", status)
	}
	return false, fmt.Sprintf("HTTP %d", status)
}

// SRun's online table can lag behind the login acknowledgment. Match the
// browser's bounded polling instead of reporting success from the login alone.
func confirmOnline(ctx context.Context, c Config) (bool, string) {
	var detail string
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return false, ctx.Err().Error()
			case <-time.After(time.Second):
			}
		}
		online, message := probe(c)
		detail = message
		if online {
			return true, detail
		}
	}
	return false, detail
}

func field(body, name string) string {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`"` + regexp.QuoteMeta(name) + `"\s*:\s*"((?:\\.|[^"\\])*)"`),
		regexp.MustCompile(`(?:^|[?&])` + regexp.QuoteMeta(name) + `=([^&,)]+)`),
		regexp.MustCompile(`(?i)["']?` + regexp.QuoteMeta(name) + `["']?\s*[:=]\s*["']?([^"'&,)}\]\s]+)`),
	}
	for _, re := range patterns {
		m := re.FindStringSubmatch(body)
		if len(m) > 1 {
			var s string
			if strings.Contains(m[1], `\`) {
				if json.Unmarshal([]byte(`"`+m[1]+`"`), &s) == nil {
					return s
				}
			}
			return m[1]
		}
	}
	return ""
}

func findIP(body string) string {
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`(?i)<input[^>]*(?:id=["']user_ip["'][^>]*value=["']([^"']+)["']|value=["']([^"']+)["'][^>]*id=["']user_ip["'])`),
		regexp.MustCompile(`(?i)\bip\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`(?i)"(?:client_ip|online_ip|user_ip)"\s*:\s*"([^"]+)"`),
	} {
		m := re.FindStringSubmatch(body)
		for i := 1; i < len(m); i++ {
			if net.ParseIP(m[i]) != nil {
				return m[i]
			}
		}
	}
	return ""
}

func srunBase64(s string) string {
	b := []byte(s)
	out := strings.Builder{}
	for i := 0; i+2 < len(b); i += 3 {
		n := uint32(b[i])<<16 | uint32(b[i+1])<<8 | uint32(b[i+2])
		out.WriteByte(srunAlphabet[n>>18])
		out.WriteByte(srunAlphabet[(n>>12)&63])
		out.WriteByte(srunAlphabet[(n>>6)&63])
		out.WriteByte(srunAlphabet[n&63])
	}
	rem := len(b) % 3
	if rem != 0 {
		i := len(b) - rem
		if rem == 2 {
			// Include the second byte before emitting the second sextet.  The
			// low two bits of the first byte and the high four bits of the
			// second byte share this sextet; emitting it too early produces a
			// subtly different payload (and SRun replies with auth_info_error).
			n := uint32(b[i])<<16 | uint32(b[i+1])<<8
			out.WriteByte(srunAlphabet[n>>18])
			out.WriteByte(srunAlphabet[(n>>12)&63])
			out.WriteByte(srunAlphabet[(n>>6)&63])
			out.WriteByte('=')
		} else {
			n := uint32(b[i]) << 16
			out.WriteByte(srunAlphabet[n>>18])
			out.WriteByte(srunAlphabet[(n>>12)&63])
			out.WriteString("==")
		}
	}
	return out.String()
}

func xencode(message, key string) string {
	if message == "" {
		return ""
	}
	toWords := func(s string, includeLen bool) []uint32 {
		b := []byte(s)
		n := (len(b) + 3) / 4
		v := make([]uint32, n)
		for i, x := range b {
			v[i/4] |= uint32(x) << (8 * (i % 4))
		}
		if includeLen {
			v = append(v, uint32(len(b)))
		}
		return v
	}
	words := toWords(message, true)
	k := toWords(key, false)
	for len(k) < 4 {
		k = append(k, 0)
	}
	n := len(words) - 1
	var z, y, sum uint32
	z = words[n]
	const delta uint32 = 0x9e3779b9
	for rounds := 6 + 52/(n+1); rounds > 0; rounds-- {
		sum += delta
		e := (sum >> 2) & 3
		for p := 0; p < n; p++ {
			y = words[p+1]
			m := (z>>5 ^ y<<2) + ((y>>3 ^ z<<4) ^ (sum ^ y))
			m += k[(uint32(p)&3)^e] ^ z
			words[p] += m
			z = words[p]
		}
		y = words[0]
		m := (z>>5 ^ y<<2) + ((y>>3 ^ z<<4) ^ (sum ^ y))
		m += k[(uint32(n)&3)^e] ^ z
		words[n] += m
		z = words[n]
	}
	var out strings.Builder
	for _, w := range words {
		out.WriteByte(byte(w))
		out.WriteByte(byte(w >> 8))
		out.WriteByte(byte(w >> 16))
		out.WriteByte(byte(w >> 24))
	}
	return out.String()
}

// recognizeCaptcha deliberately has no OCR engine linked into the default
// binary.  The two practical Go OCR options we evaluated either require a
// native Tesseract/Leptonica installation (gosseract) or a 50+ MB ONNX model
// and a shared ONNX Runtime (go-ocr/go-ddddocr).  A command hook keeps the
// keepalive binary static while allowing an operator to install whichever
// engine is appropriate for the router.  The command receives a temporary PNG
// path through the {image} token (or as the final argument when the token is
// omitted) and must print the four digits.
func recognizeCaptcha(ctx context.Context, pngData []byte, command string, timeout time.Duration) (string, error) {
	if _, _, err := image.Decode(bytes.NewReader(pngData)); err != nil {
		return "", fmt.Errorf("decode captcha image: %w", err)
	}
	if strings.TrimSpace(command) == "" {
		if _, err := exec.LookPath("tesseract"); err == nil {
			command = "tesseract {image} stdout --psm 8 -c tessedit_char_whitelist=0123456789"
		} else {
			return "", errors.New("captcha OCR is not configured (set captcha_ocr_command or install tesseract)")
		}
	}
	parts := strings.Fields(command)
	if len(parts) == 0 {
		return "", errors.New("captcha_ocr_command is empty")
	}
	tmp, err := os.CreateTemp("", "domnet-captcha-*.png")
	if err != nil {
		return "", fmt.Errorf("create captcha temporary file: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return "", fmt.Errorf("protect captcha temporary file: %w", err)
	}
	if _, err := tmp.Write(pngData); err != nil {
		tmp.Close()
		return "", fmt.Errorf("write captcha temporary file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close captcha temporary file: %w", err)
	}
	hasImage := false
	for i := range parts {
		if parts[i] == "{image}" {
			parts[i] = name
			hasImage = true
		}
	}
	if !hasImage {
		parts = append(parts, name)
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	commandCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(commandCtx, parts[0], parts[1:]...)
	out, err := cmd.Output()
	if err != nil {
		if commandCtx.Err() != nil {
			return "", fmt.Errorf("captcha OCR timeout: %w", commandCtx.Err())
		}
		if exitErr, ok := err.(*exec.ExitError); ok && len(exitErr.Stderr) > 0 {
			return "", fmt.Errorf("captcha OCR command failed: %s", strings.TrimSpace(string(exitErr.Stderr)))
		}
		return "", fmt.Errorf("captcha OCR command failed: %w", err)
	}
	digits := regexp.MustCompile(`\d`).FindAllString(string(out), -1)
	if len(digits) < 4 {
		return "", fmt.Errorf("captcha OCR returned %q, expected four digits", strings.TrimSpace(string(out)))
	}
	// Tesseract sometimes emits an extra confidence/debug number.  The first
	// contiguous four-digit token is less surprising than concatenating those
	// unrelated numbers.
	if m := regexp.MustCompile(`\d{4}`).FindString(string(out)); m != "" {
		return m, nil
	}
	return strings.Join(digits[:4], ""), nil
}

type campusSession struct {
	c       Config
	base    string
	client  *http.Client
	csrf    string
	pubKey  *rsa.PublicKey
	lastURL string
	ocr     captchaEngine
}

type diskCookie struct {
	Name   string    `json:"name"`
	Value  string    `json:"value"`
	Path   string    `json:"path,omitempty"`
	Secure bool      `json:"secure,omitempty"`
	Expiry time.Time `json:"expiry,omitempty"`
}

func newCampusSession(c Config) (*campusSession, error) {
	base := strings.TrimRight(strings.TrimSpace(c.CampusAuthURL), "/")
	if base == "" {
		return nil, errors.New("campus_auth_url is empty")
	}
	if _, err := url.ParseRequestURI(base); err != nil {
		return nil, fmt.Errorf("invalid campus_auth_url: %w", err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("create campus cookie jar: %w", err)
	}
	s := &campusSession{c: c, base: base, client: &http.Client{Transport: wiredTransport(c), Timeout: time.Duration(c.RequestTimeout * 3 * float64(time.Second)), Jar: jar, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}}
	s.loadCookies()
	return s, nil
}

func (s *campusSession) endpoint(path string) string {
	if path == "" {
		return s.base + "/"
	}
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		return path
	}
	return s.base + "/" + strings.TrimLeft(path, "/")
}

func (s *campusSession) request(ctx context.Context, method, path string, values url.Values, referer string) (int, http.Header, []byte, error) {
	if referer == "" {
		referer = s.endpoint("/")
	}
	headers := make(http.Header)
	headers.Set("Referer", referer)
	// Yii's AJAX actions are normally called with this header. The server
	// currently accepts requests without it, but matching the browser client
	// avoids redirects/HTML responses on stricter deployments.
	headers.Set("X-Requested-With", "XMLHttpRequest")
	if s.csrf != "" {
		headers.Set("X-CSRF-Token", s.csrf)
	}
	s.lastURL = s.endpoint(path)
	return getBodyHeaders(ctx, s.client, method, s.lastURL, values, headers)
}

func extractHTMLAttr(body, tag, attr, value string) string {
	quoted := regexp.QuoteMeta(value)
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`(?is)<` + tag + `\b[^>]*\b` + attr + `\s*=\s*["']` + quoted + `["'][^>]*\bvalue\s*=\s*["'](.*?)["']`),
		regexp.MustCompile(`(?is)<` + tag + `\b[^>]*\bvalue\s*=\s*["'](.*?)["'][^>]*\b` + attr + `\s*=\s*["']` + quoted + `["']`),
	} {
		if m := re.FindStringSubmatch(body); len(m) > 1 {
			return html.UnescapeString(m[1])
		}
	}
	return ""
}

func extractCSRF(body string) string {
	if v := extractHTMLAttr(body, "input", "name", "_csrf-8800"); v != "" {
		return v
	}
	re := regexp.MustCompile(`(?is)<meta\b[^>]*\bname\s*=\s*["']csrf-token["'][^>]*\bcontent\s*=\s*["'](.*?)["']`)
	if m := re.FindStringSubmatch(body); len(m) > 1 {
		return html.UnescapeString(m[1])
	}
	return ""
}

func parseCampusLoginPage(body []byte) (csrf, publicKey, captchaURL string, err error) {
	text := string(body)
	csrf = extractCSRF(text)
	publicKey = extractHTMLAttr(text, "input", "id", "public")
	if publicKey == "" {
		return "", "", "", errors.New("campus login page did not contain RSA public key")
	}
	// Keep accepting either attribute order; Yii themes occasionally emit
	// `src` before `id` on the captcha image.
	for _, reCaptcha := range []*regexp.Regexp{
		regexp.MustCompile(`(?is)<img\b[^>]*\bid\s*=\s*["']loginform-verifycode-image["'][^>]*\bsrc\s*=\s*["'](.*?)["']`),
		regexp.MustCompile(`(?is)<img\b[^>]*\bsrc\s*=\s*["'](.*?)["'][^>]*\bid\s*=\s*["']loginform-verifycode-image["']`),
	} {
		if m := reCaptcha.FindStringSubmatch(text); len(m) > 1 {
			captchaURL = html.UnescapeString(m[1])
			break
		}
	}
	if captchaURL == "" {
		return "", "", "", errors.New("campus login page did not contain captcha URL")
	}
	if csrf == "" {
		return "", "", "", errors.New("campus login page did not contain CSRF token")
	}
	return csrf, publicKey, captchaURL, nil
}

func parseRSAPublicKey(pemText string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemText)))
	if block == nil {
		return nil, errors.New("invalid PEM public key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse RSA public key: %w", err)
	}
	rsaKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key is %T, not RSA", key)
	}
	return rsaKey, nil
}

func (s *campusSession) encryptPassword(password string) (string, error) {
	if s.pubKey == nil {
		return "", errors.New("campus RSA public key is unavailable")
	}
	ciphertext, err := rsa.EncryptPKCS1v15(rand.Reader, s.pubKey, []byte(password))
	if err != nil {
		return "", fmt.Errorf("encrypt campus password: %w", err)
	}
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func (s *campusSession) recognizeCaptcha(ctx context.Context, pngData []byte) (string, error) {
	// Supplying all three paths selects the in-process Go DdddOCR engine in the
	// `-tags ddddocr` build. It is built without CGO through purego, but still
	// loads the ONNX Runtime shared object at runtime and is therefore opt-in.
	if s.c.CaptchaOCRRuntime != "" && s.c.CaptchaOCRModel != "" && s.c.CaptchaOCRDict != "" {
		if s.ocr == nil {
			engine, err := newCaptchaEngine(s.c)
			if err != nil {
				return "", fmt.Errorf("initialize Go DdddOCR: %w", err)
			}
			s.ocr = engine
		}
		img, _, err := image.Decode(bytes.NewReader(pngData))
		if err != nil {
			return "", fmt.Errorf("decode captcha image for Go DdddOCR: %w", err)
		}
		result, err := s.ocr.Classification(img)
		if err != nil {
			return "", fmt.Errorf("Go DdddOCR: %w", err)
		}
		return normalizeCaptchaCode(result)
	}
	result, err := recognizeCaptcha(ctx, pngData, s.c.CaptchaOCRCommand, time.Duration(s.c.RequestTimeout*float64(time.Second)))
	if err != nil {
		return "", err
	}
	return normalizeCaptchaCode(result)
}

func normalizeCaptchaCode(value string) (string, error) {
	// OCR engines commonly confuse visually similar glyphs.  The UESTC
	// CAPTCHA is numeric, so these conservative substitutions are useful while
	// still rejecting arbitrary prose from a misconfigured command.
	replacements := strings.NewReplacer("O", "0", "o", "0", "D", "0", "I", "1", "i", "1", "l", "1", "L", "1", "Z", "2", "z", "2", "E", "3", "e", "3", "A", "4", "a", "4", "S", "5", "s", "5", "G", "6", "g", "6", "T", "7", "t", "7", "B", "8", "b", "8", "q", "9", "Q", "9")
	value = replacements.Replace(strings.TrimSpace(value))
	if m := regexp.MustCompile(`\d{4}`).FindString(value); m != "" {
		return m, nil
	}
	// Some command-line OCR frontends print one character per token (for
	// example `2 6 3 8`). Accept separators while still requiring at least
	// four recognized digits; the server-side captcha hash check rejects a
	// wrong candidate before form submission.
	if digits := regexp.MustCompile(`\d`).FindAllString(value, -1); len(digits) >= 4 {
		return strings.Join(digits[:4], ""), nil
	}
	return "", fmt.Errorf("OCR returned %q, expected four digits", strings.TrimSpace(value))
}

func captchaHash(code string) int {
	h := 0
	for i, r := range code {
		h += int(r) << i
	}
	return h
}

func parseCaptchaRefresh(body []byte) (string, int) {
	var result struct {
		Hash1 int    `json:"hash1"`
		Hash2 int    `json:"hash2"`
		URL   string `json:"url"`
	}
	if json.Unmarshal(body, &result) != nil {
		return "", 0
	}
	if result.Hash1 == 0 {
		result.Hash1 = result.Hash2
	}
	return result.URL, result.Hash1
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func (s *campusSession) close() {
	if s.ocr != nil {
		s.ocr.Destroy()
		s.ocr = nil
	}
}

func (s *campusSession) authenticate(ctx context.Context) error {
	if s.c.CampusUsername == "" || s.c.CampusPassword == "" {
		return errors.New("campus_username and campus_password are required for binding management")
	}
	// A CAPTCHA that cannot be read is equivalent to a person pressing the
	// image to request a new one. Keep this bounded so a broken OCR runtime or
	// an unavailable portal cannot spin forever (and consume the whole binding
	// recovery context). The retry count is configurable for deployments whose
	// OCR accuracy benefits from a larger sample of refreshed images.
	maxCaptchaAttempts := s.c.CaptchaOCRRetries
	if maxCaptchaAttempts <= 0 {
		maxCaptchaAttempts = defaultCaptchaOCRRetries
	}
	if maxCaptchaAttempts > maxCaptchaOCRRetries {
		maxCaptchaAttempts = maxCaptchaOCRRetries
	}
	var lastErr error
	for attempt := 1; attempt <= maxCaptchaAttempts; attempt++ {
		status, _, page, err := s.request(ctx, http.MethodGet, "/", nil, "")
		if err != nil {
			return fmt.Errorf("campus login page: %w", err)
		}
		if status < 200 || status >= 400 {
			return fmt.Errorf("campus login page: HTTP %d", status)
		}
		csrf, publicText, captchaPath, err := parseCampusLoginPage(page)
		if err != nil {
			return err
		}
		s.csrf = csrf
		s.pubKey, err = parseRSAPublicKey(publicText)
		if err != nil {
			return err
		}
		// Refreshing through Yii's own endpoint gives us the server-side hash.
		// It cannot uniquely reveal the code (many four-digit strings collide),
		// but it lets us reject an OCR result before consuming the CAPTCHA with a
		// failed form submission.
		expectedHash := 0
		if refreshStatus, _, refreshBody, refreshErr := s.request(ctx, http.MethodGet, "/site/captcha?refresh=1", nil, s.endpoint("/")); refreshErr == nil && refreshStatus >= 200 && refreshStatus < 300 {
			if refreshedPath, hash := parseCaptchaRefresh(refreshBody); refreshedPath != "" {
				captchaPath, expectedHash = refreshedPath, hash
			}
		}
		status, _, captcha, err := s.request(ctx, http.MethodGet, captchaPath, nil, s.endpoint("/"))
		if err != nil {
			return fmt.Errorf("campus captcha: %w", err)
		}
		if status < 200 || status >= 300 {
			return fmt.Errorf("campus captcha: HTTP %d", status)
		}
		code, err := s.recognizeCaptcha(ctx, captcha)
		if err != nil {
			// Do not consume the current CAPTCHA with a login submission when OCR
			// could not produce four digits. The next iteration requests a fresh
			// image through /site/captcha?refresh=1 before trying again.
			lastErr = fmt.Errorf("captcha OCR attempt %d/%d: %w", attempt, maxCaptchaAttempts, err)
			continue
		}
		if expectedHash != 0 && captchaHash(code) != expectedHash {
			lastErr = fmt.Errorf("OCR result rejected by captcha hash (got %d, expected %d)", captchaHash(code), expectedHash)
			continue
		}
		encrypted, err := s.encryptPassword(s.c.CampusPassword)
		if err != nil {
			return err
		}
		values := url.Values{"LoginForm[username]": {s.c.CampusUsername}, "LoginForm[password]": {encrypted}, "LoginForm[verifyCode]": {code}}
		status, _, response, err := s.request(ctx, http.MethodPost, "/site/validate-user", values, s.endpoint("/"))
		if err != nil {
			return fmt.Errorf("campus user validation: %w", err)
		}
		if status < 200 || status >= 300 {
			return fmt.Errorf("campus user validation: HTTP %d", status)
		}
		var result struct {
			Success  bool   `json:"success"`
			Message  string `json:"message"`
			InputSMS bool   `json:"inputSms"`
		}
		if json.Unmarshal(response, &result) != nil || !result.Success {
			message := strings.TrimSpace(string(response))
			if result.Message != "" {
				message = result.Message
			}
			lastErr = fmt.Errorf("campus user validation rejected captcha/password: %s", message)
			if !strings.Contains(message, "验证码") && !strings.Contains(strings.ToLower(message), "captcha") && !strings.Contains(strings.ToLower(message), "verify") {
				return lastErr
			}
			continue
		}
		values = url.Values{"_csrf-8800": {s.csrf}, "LoginForm[username]": {s.c.CampusUsername}, "LoginForm[password]": {encrypted}, "LoginForm[smsCode]": {""}, "LoginForm[verifyCode]": {code}}
		status, headers, _, err := s.request(ctx, http.MethodPost, "/", values, s.endpoint("/"))
		if err != nil {
			return fmt.Errorf("campus login: %w", err)
		}
		if status != http.StatusFound && status != http.StatusSeeOther && (status < 200 || status >= 300) {
			return fmt.Errorf("campus login: HTTP %d", status)
		}
		if status >= 300 && status < 400 && strings.Contains(strings.ToLower(headers.Get("Location")), "login") {
			return errors.New("campus login was redirected back to login page")
		}
		return nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("captcha authentication failed after %d attempts", maxCaptchaAttempts)
	}
	return lastErr
}

func stripHTML(s string) string {
	s = html.UnescapeString(s)
	s = regexp.MustCompile(`(?is)<[^>]*>`).ReplaceAllString(s, " ")
	return strings.Join(strings.Fields(s), " ")
}

func parseCarriersPage(body []byte) (BindingState, string) {
	text := html.UnescapeString(string(body))
	rowRe := regexp.MustCompile(`(?is)<tr\b[^>]*\bdata-key\s*=\s*["']12["'][^>]*>(.*?)</tr>`)
	m := rowRe.FindStringSubmatch(text)
	if len(m) < 2 {
		return BindingUnknown, "mobile carrier row not found"
	}
	row := m[1]
	tdRe := regexp.MustCompile(`(?is)<td\b[^>]*\bdata-col-seq\s*=\s*["']3["'][^>]*>(.*?)</td>`)
	account := ""
	if td := tdRe.FindStringSubmatch(row); len(td) > 1 {
		account = stripHTML(td[1])
	}
	if account == "--" || account == "" {
		return BindingUnbound, "mobile carrier is unbound"
	}
	// The action link is omitted by some themes, while the account cell still
	// unambiguously carries the bound identity.
	if strings.Contains(account, "@") || strings.Contains(row, "解绑") || strings.Contains(strings.ToLower(row), "carriers/update") {
		return BindingBound, "mobile carrier bound to " + account
	}
	return BindingUnknown, "mobile carrier row has unrecognized action (" + account + ")"
}

func mobileBindingMatches(displayed, expected string) bool {
	displayed = strings.TrimSpace(displayed)
	expected = strings.TrimSpace(expected)
	if displayed == "" || expected == "" || displayed == "--" {
		return false
	}
	dp, ds, okD := strings.Cut(displayed, "@")
	ep, es, okE := strings.Cut(expected, "@")
	if !okD || !okE || dp != ep || len(es) < 2 {
		return false
	}
	// The UI masks the middle of the carrier suffix (cmccgx -> ****gx).
	return strings.HasSuffix(ds, es[len(es)-2:])
}

func (s *campusSession) carriers(ctx context.Context) (BindingState, string, []byte, error) {
	status, _, body, err := s.request(ctx, http.MethodGet, "/carriers", nil, s.endpoint("/home"))
	if err != nil {
		return BindingUnknown, "", nil, err
	}
	if status < 200 || status >= 300 {
		return BindingUnknown, "", body, fmt.Errorf("carriers page: HTTP %d", status)
	}
	if csrf := extractCSRF(string(body)); csrf != "" {
		s.csrf = csrf
	}
	state, msg := parseCarriersPage(body)
	return state, msg, body, nil
}

func (s *campusSession) unbindMobile(ctx context.Context) error {
	status, _, body, err := s.request(ctx, http.MethodPost, "/carriers/update?id=12", url.Values{"_csrf-8800": {s.csrf}}, s.endpoint("/carriers"))
	if err != nil {
		return fmt.Errorf("unbind mobile carrier: %w", err)
	}
	if status < 200 || status >= 400 {
		return fmt.Errorf("unbind mobile carrier: HTTP %d", status)
	}
	var result struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &result) == nil && !result.Success && result.Message != "" {
		return errors.New(result.Message)
	}
	return nil
}

func (s *campusSession) bindMobile(ctx context.Context) error {
	status, _, body, err := s.request(ctx, http.MethodGet, "/carriers/get-product-dpdk?id=12", nil, s.endpoint("/carriers"))
	if err != nil {
		return fmt.Errorf("get mobile product: %w", err)
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("get mobile product: HTTP %d", status)
	}
	var products []struct {
		Name string `json:"name"`
		IP   string `json:"ip"`
		Pwd  string `json:"pwd"`
	}
	if err := json.Unmarshal(body, &products); err != nil || len(products) == 0 {
		return fmt.Errorf("get mobile product: invalid response %q", strings.TrimSpace(string(body)))
	}
	index := 0
	values := url.Values{"phone": {s.c.MobileUsername}, "password": {s.c.MobilePassword}, "product_id": {"12"}, "index": {fmt.Sprint(index)}}
	status, _, body, err = s.request(ctx, http.MethodPost, "/carriers/ajax-validate-dpdk", values, s.endpoint("/carriers"))
	if err != nil {
		return fmt.Errorf("validate mobile carrier account: %w", err)
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("validate mobile carrier account: HTTP %d", status)
	}
	var validate struct {
		Success string `json:"success"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &validate) != nil || validate.Success == "" || (validate.Success != "direct" && validate.Success != "true") {
		return fmt.Errorf("validate mobile carrier account: %s", strings.TrimSpace(string(body)))
	}
	if validate.Success == "true" {
		if err := s.pollMobileValidation(ctx, index); err != nil {
			return err
		}
	}
	values = url.Values{"_csrf-8800": {s.csrf}, "PhoneForm[id]": {"12"}, "PhoneForm[dpdk_index]": {fmt.Sprint(index)}, "PhoneForm[phone]": {s.c.MobileUsername}, "PhoneForm[phone2]": {s.c.MobileUsername}, "PhoneForm[password]": {s.c.MobilePassword}, "PhoneForm[password2]": {s.c.MobilePassword}}
	status, headers, body, err := s.request(ctx, http.MethodPost, "/carriers", values, s.endpoint("/carriers"))
	if err != nil {
		return fmt.Errorf("bind mobile carrier: %w", err)
	}
	if status < 200 || status >= 400 {
		return fmt.Errorf("bind mobile carrier: HTTP %d", status)
	}
	if status >= 300 {
		if strings.Contains(strings.ToLower(headers.Get("Location")), "login") {
			return errors.New("bind mobile carrier redirected to login")
		}
		// A few Yii deployments answer an AJAX form with a redirect instead of
		// JSON. A non-login redirect means the form was accepted.
		return nil
	}
	var result struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &result) == nil {
		if !result.Success {
			return fmt.Errorf("bind mobile carrier: %s", result.Message)
		}
		return nil
	}
	return fmt.Errorf("bind mobile carrier: unexpected response %q", strings.TrimSpace(string(body)))
}

// pollMobileValidation mirrors the browser's asynchronous DPDK validation
// flow. Most accounts return {"success":"direct"}; when the portal returns
// {"success":"true"}, it exposes the result through /carriers/polling.
func (s *campusSession) pollMobileValidation(ctx context.Context, index int) error {
	for attempt := 1; attempt <= 10; attempt++ {
		if attempt > 1 {
			timer := time.NewTimer(3 * time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return fmt.Errorf("poll mobile carrier validation: %w", ctx.Err())
			case <-timer.C:
			}
		}
		q := url.Values{"phone": {s.c.MobileUsername}, "pass": {s.c.MobilePassword}, "pid": {"12"}, "index": {fmt.Sprint(index)}}
		status, _, body, err := s.request(ctx, http.MethodGet, "/carriers/polling?"+q.Encode(), nil, s.endpoint("/carriers"))
		if err != nil {
			return fmt.Errorf("poll mobile carrier validation: %w", err)
		}
		if status < 200 || status >= 300 {
			return fmt.Errorf("poll mobile carrier validation: HTTP %d", status)
		}
		result := strings.TrimSpace(string(body))
		if strings.EqualFold(result, "prossing") || strings.EqualFold(result, "processing") {
			continue
		}
		if strings.Contains(strings.ToLower(result), "succeed") || strings.Contains(result, "成功") {
			return nil
		}
		if result == "" {
			result = "empty response"
		}
		return fmt.Errorf("poll mobile carrier validation rejected account: %s", result)
	}
	return errors.New("poll mobile carrier validation timed out after 10 attempts")
}

func (s *campusSession) loadCookies() {
	if s.c.BindingCookieFile == "" {
		return
	}
	b, err := os.ReadFile(s.c.BindingCookieFile)
	if err != nil {
		return
	}
	var disk []diskCookie
	if json.Unmarshal(b, &disk) != nil {
		return
	}
	u, err := url.Parse(s.base)
	if err != nil {
		return
	}
	var cookies []*http.Cookie
	for _, d := range disk {
		if d.Name == "" || d.Value == "" || (!d.Expiry.IsZero() && time.Now().After(d.Expiry)) {
			continue
		}
		cookies = append(cookies, &http.Cookie{Name: d.Name, Value: d.Value, Path: d.Path, Secure: d.Secure, Expires: d.Expiry})
	}
	s.client.Jar.SetCookies(u, cookies)
}

func (s *campusSession) saveCookies() {
	if s.c.BindingCookieFile == "" || s.client.Jar == nil {
		return
	}
	u, err := url.Parse(s.base)
	if err != nil {
		return
	}
	cookies := s.client.Jar.Cookies(u)
	disk := make([]diskCookie, 0, len(cookies))
	for _, c := range cookies {
		disk = append(disk, diskCookie{Name: c.Name, Value: c.Value, Path: c.Path, Secure: c.Secure, Expiry: c.Expires})
	}
	b, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(s.c.BindingCookieFile), 0700); err != nil && filepath.Dir(s.c.BindingCookieFile) != "." {
		return
	}
	if err := os.WriteFile(s.c.BindingCookieFile, b, 0600); err == nil {
		// WriteFile preserves an existing file's mode. Enforce 0600 even when
		// an operator created the cookie file with looser permissions earlier.
		_ = os.Chmod(s.c.BindingCookieFile, 0600)
	}
}

func ensureBinding(c Config) (BindingState, string, error) {
	s, err := newCampusSession(c)
	if err != nil {
		return BindingUnknown, "", err
	}
	defer s.saveCookies()
	defer s.close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(c.RequestTimeout*4*float64(time.Second)))
	defer cancel()
	state, msg, _, err := s.carriers(ctx)
	if err != nil || state == BindingUnknown {
		if err := s.authenticate(ctx); err != nil {
			return BindingUnknown, "self-service login: " + err.Error(), err
		}
		state, msg, _, err = s.carriers(ctx)
	}
	if err != nil {
		return BindingUnknown, "carriers: " + err.Error(), err
	}
	if state == BindingBound {
		account := strings.TrimPrefix(msg, "mobile carrier bound to ")
		if mobileBindingMatches(account, c.MobileUsername) {
			return state, msg, nil
		}
		if !c.BindingAutoRebind {
			return state, msg + "; configured account differs (auto rebind disabled)", nil
		}
		if err := s.unbindMobile(ctx); err != nil {
			return BindingUnknown, "automatic rebind: " + err.Error(), err
		}
		state, msg, _, err = s.carriers(ctx)
		if err != nil || state != BindingUnbound {
			return BindingUnknown, "automatic rebind did not reach unbound state", err
		}
	}
	if state == BindingUnbound {
		if err := s.bindMobile(ctx); err != nil {
			return BindingUnbound, "bind mobile carrier: " + err.Error(), err
		}
		return BindingBound, "mobile carrier bound successfully", nil
	}
	return state, msg, nil
}

// mobileLoginCredentials returns the account used by the SRun portal.  The
// carrier account (MobileUsername/MobilePassword) is only for the 8800
// binding workflow; using it here makes an otherwise valid direct login look
// like an empty/unknown third-party account (E2901).  Keep a fallback for
// existing configurations: the unified campus account is also the SRun
// account, with the portal's mobile domain @cmcc unless overridden.
func mobileLoginCredentials(c Config) (string, string) {
	if c.AuthMode == "campus" {
		return strings.TrimSpace(c.CampusUsername), c.CampusPassword
	}
	user := strings.TrimSpace(c.MobileLoginUsername)
	password := c.MobileLoginPassword
	if user == "" {
		user = strings.TrimSpace(c.CampusUsername)
	}
	if password == "" {
		password = c.CampusPassword
	}
	if user != "" && !strings.Contains(user, "@") {
		domain := strings.TrimSpace(c.MobileLoginDomain)
		if domain == "" {
			domain = "@cmcc"
		} else if !strings.HasPrefix(domain, "@") {
			domain = "@" + domain
		}
		user += domain
	}
	return user, password
}

func login(c Config) (bool, string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(c.RequestTimeout*3*float64(time.Second)))
	defer cancel()
	client := newClient(c, true)
	portalBase := strings.TrimRight(c.MobileAuthURL, "/")
	// Request the same page as the browser.  The root endpoint is only a meta
	// refresh and therefore contains no client IP on this deployment.
	pageQuery := url.Values{"ac_id": {c.MobileACID}, "theme": {"pro"}}
	status, _, page, err := getBody(ctx, client, http.MethodGet, portalBase+"/srun_portal_pc?"+pageQuery.Encode(), nil)
	if err != nil {
		return false, "login page: " + err.Error()
	}
	if status < 200 || status >= 400 {
		return false, fmt.Sprintf("login page: HTTP %d", status)
	}
	ip := findIP(string(page))
	user, password := mobileLoginCredentials(c)
	if user == "" || password == "" {
		return false, "SRun login username/password are not configured"
	}
	challengeURL := portalBase + "/cgi-bin/get_challenge"
	challengeCallback := "jQuery_domnet"
	q := url.Values{"callback": {challengeCallback}, "username": {user}, "_": {strconv.FormatInt(time.Now().UnixMilli(), 10)}}
	if ip != "" {
		q.Set("ip", ip)
	}
	status, _, challenge, err := getBody(ctx, client, http.MethodGet, challengeURL+"?"+q.Encode(), nil)
	if err != nil {
		return false, "challenge: " + err.Error()
	}
	if status < 200 || status >= 300 {
		return false, fmt.Sprintf("challenge: HTTP %d", status)
	}
	token := field(string(challenge), "challenge")
	if token == "" {
		return false, "challenge token missing: " + string(challenge)
	}
	if ip == "" {
		ip = field(string(challenge), "client_ip")
		if ip == "" {
			ip = field(string(challenge), "online_ip")
		}
	}
	if ip == "" {
		return false, "portal did not return client IP"
	}
	infoObj := srunInfo{Username: user, Password: password, IP: ip, ACID: c.MobileACID, EncVer: "srun_bx1"}
	infoBytes, _ := json.Marshal(infoObj)
	encryptedInfo := "{SRBX1}" + srunBase64(xencode(string(infoBytes), token))
	h := hmac.New(md5.New, []byte(token))
	h.Write([]byte(password))
	md := hex.EncodeToString(h.Sum(nil))
	checksum := token + user + token + md + token + c.MobileACID + token + ip + token + "200" + token + "1" + token + encryptedInfo
	sh := sha1.Sum([]byte(checksum))
	checksumHex := hex.EncodeToString(sh[:])
	// Keep the informational fields and callback names used by the browser
	// client captured in the UESTC HAR. Some SRun deployments ignore these
	// fields, while others reject the request when they differ from the page.
	params := url.Values{
		"callback":     {challengeCallback},
		"action":       {"login"},
		"username":     {user},
		"password":     {"{MD5}" + md},
		"os":           {"Linux"},
		"name":         {"Linux"},
		"nas_ip":       {""},
		"double_stack": {"0"},
		"chksum":       {checksumHex},
		"info":         {encryptedInfo},
		"ac_id":        {c.MobileACID},
		"ip":           {ip},
		"n":            {"200"},
		"type":         {"1"},
		"captchaVal":   {""},
		"ap_id":        {""},
		"ap_ip":        {""},
		"mac":          {""},
		"_":            {strconv.FormatInt(time.Now().UnixMilli(), 10)},
	}
	status, _, response, err := getBody(ctx, client, http.MethodGet, portalBase+"/cgi-bin/srun_portal?"+params.Encode(), nil)
	if err != nil {
		return false, "login: " + err.Error()
	}
	if status < 200 || status >= 300 {
		return false, fmt.Sprintf("login: HTTP %d", status)
	}
	body := string(response)
	e := strings.ToLower(field(body, "error"))
	res := strings.ToLower(field(body, "res"))
	ecode := strings.TrimSpace(field(body, "ecode"))
	msg := field(body, "error_msg")
	if msg == "" {
		msg = field(body, "error")
	}
	if e == "ok" || res == "ok" || strings.Contains(body, "login_ok") {
		return true, msg
	}
	if msg == "" {
		msg = body
	}
	// Some SRun deployments expose the useful carrier state only in `ecode`
	// (for example E2555 = “未绑定运营商帐号”) and leave error_msg empty. Keep
	// that code in the returned message so the recovery classifier can make a
	// positive decision without treating every login_error as unbound.
	if ecode != "" && ecode != "0" && !strings.Contains(strings.ToLower(msg), strings.ToLower(ecode)) {
		msg = ecode + ": " + msg
	}
	return false, msg
}

// isUnboundAuthError deliberately matches only explicit "not bound" errors
// returned by the mobile portal. In particular, the current frontend maps
// E2555 and E2901/Third party -101 (UserNameOrPasswordIsEmpty) to “请绑定运营商
// 账号之后再进行认证操作”. Other failures (bad credentials, timeouts, server
// errors, etc.) must not trigger a self-service login and CAPTCHA OCR.
func isUnboundAuthError(message string) bool {
	text := strings.ToLower(stripHTML(strings.TrimSpace(message)))
	if text == "" {
		return false
	}
	for _, marker := range []string{
		"未绑定",
		"请绑定运营商账号之后再进行认证",
		"请绑定运营商帐号之后再进行认证",
		"账号未绑定",
		"用户未绑定",
		"未绑定运营商",
		"e2555",
		"e2901: (third party -101)",
		"e2901:(thirdparty-101)",
		"third party -101",
		"thirdparty-101",
		"operator not bound",
		"carrier not bound",
		"not bound",
		"unbound",
		"no carrier",
	} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

func isGenericAuthenticationFailure(message string) bool {
	return strings.EqualFold(strings.TrimSpace(stripHTML(message)), "authentication fail")
}

// authenticateWithBindingRecovery always attempts the inexpensive SRun login
// first. The CAPTCHA-bearing 8800 flow is entered only after an explicit
// "unbound" result, either from SRun or from the optional self-service probe.
// A successful binding is followed by one fresh SRun login attempt.
func authenticateWithBindingRecovery(c Config) (bool, string) {
	ok, message := login(c)
	if c.AuthMode == "campus" {
		return ok, message
	}
	shouldRecover := isUnboundAuthError(message)
	// A generic "Authentication fail" is deliberately not enough to enter
	// the 8800 self-service flow. The rad_user_info probe is used by probe()
	// to determine online/offline state; it cannot prove that a carrier is
	// unbound. Only explicit SRun not-bound markers may trigger OCR/binding.
	if ok || !shouldRecover {
		return ok, message
	}

	state, bindingMessage, err := ensureBinding(c)
	if err != nil {
		if bindingMessage == "" {
			bindingMessage = err.Error()
		}
		return false, "binding: " + bindingMessage
	}
	if state != BindingBound {
		return false, "binding: " + bindingMessage
	}
	return login(c)
}

type BindingState int

const (
	BindingUnknown BindingState = iota
	BindingBound
	BindingUnbound
)

// checkBinding is retained for compatibility with older callers/configs, but
// is intentionally not used by the authentication path: /check requires an
// authenticated 8800 session and returns “非法请求” anonymously.
func checkBinding(c Config) (BindingState, string) {
	if c.BindingCheckURL == "" {
		return BindingUnknown, "binding_check_url is empty"
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(c.RequestTimeout*float64(time.Second)))
	defer cancel()
	status, headers, body, err := getBody(ctx, newClient(c, false), http.MethodGet, c.BindingCheckURL, nil)
	if err != nil {
		return BindingUnknown, err.Error()
	}
	loc := headers.Get("Location")
	if status >= 300 && status < 400 {
		if strings.Contains(strings.ToLower(loc), "login") {
			return BindingUnknown, "self-service requires login (HTTP redirect)"
		}
		return BindingUnknown, fmt.Sprintf("HTTP %d -> %s", status, loc)
	}
	text := strings.ToLower(string(body))
	if status < 200 || status >= 300 {
		return BindingUnknown, fmt.Sprintf("HTTP %d", status)
	}
	if strings.Contains(text, "非法请求") {
		return BindingUnknown, "self-service /check rejected anonymous request (login required)"
	}
	// The self-service UI has changed route names over time. Accept common JSON
	// and HTML spellings, while never treating an ordinary login page as bound.
	if strings.Contains(text, "loginform") || strings.Contains(text, "登录") && strings.Contains(text, "验证码") {
		return BindingUnknown, "self-service login page (binding not exposed without a session)"
	}
	for _, k := range []string{"cmccgx", "@cmcc", "中国移动", "移动宽带"} {
		if strings.Contains(text, k) {
			return BindingBound, "mobile carrier marker found"
		}
	}
	for _, k := range []string{"未绑定", "未开通", "unbind", "unbound", "not bound"} {
		if strings.Contains(text, k) {
			return BindingUnbound, "unbound marker found"
		}
	}
	return BindingUnknown, fmt.Sprintf("HTTP %d (status not recognized)", status)
}

func run(ctx context.Context, c Config, once bool) int {
	interval := time.Duration(c.ProbeInterval * float64(time.Second))
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	first := true
	var lastLogin time.Time
	for first || !once {
		select {
		case <-ctx.Done():
			return 0
		default:
		}
		first = false
		online, detail := probe(c)
		if online {
			logInfof("wired %s online (%s)", c.Interface, detail)
		} else {
			if !lastLogin.IsZero() && time.Since(lastLogin) < time.Duration(c.LoginCooldown*float64(time.Second)) {
				logInfof("wired connection offline (%s); login cooldown active", detail)
			} else {
				lastLogin = time.Now()
				logInfof("wired connection offline (%s); trying direct SRun authentication", detail)
				ok, res := authenticateWithBindingRecovery(c)
				if ok {
					logInfof("SRun authentication accepted: %s", debugBody([]byte(res)))
					// Confirm the session through the same bound interface. HTTP 200
					// or a login acknowledgment alone does not prove it is online.
					online, detail = confirmOnline(ctx, c)
					if online {
						logInfof("wired %s online after authentication (%s)", c.Interface, detail)
					} else {
						logWarnf("SRun accepted login but wired session is not online (%s)", detail)
					}
				} else {
					logWarnf("SRun authentication failed: %s", debugBody([]byte(res)))
				}
			}
		}
		if once {
			if !online {
				return 1
			}
			break
		}
		select {
		case <-ctx.Done():
			return 0
		case <-ticker.C:
		}
	}
	return 0
}

func main() {
	path := flag.String("config", "config.json", "JSON configuration file")
	once := flag.Bool("once", false, "run one check and exit")
	logLevelFlag := flag.String("log-level", "", "log level: error, warn, info or debug (overrides config/environment)")
	flag.Parse()
	c, err := loadConfig(*path)
	if err != nil {
		logErrorf("%v", err)
		os.Exit(2)
	}
	if *logLevelFlag != "" {
		if err := setLogLevel(*logLevelFlag); err != nil {
			logErrorf("%v", err)
			os.Exit(2)
		}
	} else if err := setLogLevel(c.LogLevel); err != nil {
		logErrorf("%v", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, c, *once))
}
