package main

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var errCaptcha = errors.New("认证服务器要求图形验证码；当前二进制未集成视觉识别，已暂停自动重试")

type Session struct {
	Online   bool   `json:"online"`
	Username string `json:"username,omitempty"`
	IP       string `json:"ip,omitempty"`
}

type Authenticator interface {
	Probe(context.Context, Config) (Session, error)
	Login(context.Context, Config) error
}

type srunClient struct{ base string }

func newPortalClient(c Config) *http.Client {
	d := net.Dialer{Timeout: time.Duration(c.RequestTimeout) * time.Second}
	if c.SourceIP != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(c.SourceIP)}
	}
	d.Control = func(_, _ string, rc syscall.RawConn) error {
		var bindErr error
		if err := rc.Control(func(fd uintptr) {
			bindErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, c.Interface)
		}); err != nil {
			return err
		}
		return bindErr
	}
	return &http.Client{
		Transport:     &http.Transport{Proxy: nil, DialContext: d.DialContext, DisableKeepAlives: true},
		Timeout:       time.Duration(c.RequestTimeout) * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (s srunClient) get(ctx context.Context, c Config, path string, q url.Values) ([]byte, error) {
	base := s.base
	if base == "" {
		base = portalURL
	}
	endpoint := base + path
	if len(q) > 0 {
		endpoint += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, errors.New("无法构造认证请求")
	}
	req.Header.Set("User-Agent", "domnet/2 (Linux; campus wired)")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Referer", base+"/")
	resp, err := newPortalClient(c).Do(req)
	if err != nil {
		// url.Error contains the full query (account, password digest, token).
		// Return only the underlying network error, never the request URL.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("有线请求失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("认证接口返回 HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return nil, errors.New("读取认证响应失败")
	}
	if len(data) > 1<<20 {
		return nil, errors.New("认证响应过大")
	}
	return data, nil
}

func unwrapJSON(body []byte) []byte {
	s := strings.TrimSpace(strings.TrimPrefix(string(body), "\ufeff"))
	if !strings.HasPrefix(s, "{") {
		if a, b := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')'); a >= 0 && b > a {
			s = strings.TrimSpace(s[a+1 : b])
		}
	}
	return []byte(s)
}

func parseSession(body []byte) (Session, error) {
	text := strings.TrimSpace(string(body))
	if text == "not_online_error" {
		return Session{}, nil
	}
	var d struct {
		Error string `json:"error"`
		User  string `json:"user_name"`
		IP    string `json:"online_ip"`
	}
	if json.Unmarshal(unwrapJSON(body), &d) == nil {
		if d.Error == "not_online_error" {
			return Session{}, nil
		}
		// Never count an error with residual account/IP fields as an online record.
		if (d.Error == "ok" || d.Error == "") && d.User != "" && net.ParseIP(d.IP) != nil {
			return Session{Online: true, Username: d.User, IP: d.IP}, nil
		}
		return Session{}, errors.New("无法确认在线会话，服务器未返回有效账号和 IP")
	}
	fields := strings.Split(text, ",")
	if len(fields) >= 9 && strings.TrimSpace(fields[0]) != "" && net.ParseIP(strings.TrimSpace(fields[8])) != nil {
		return Session{Online: true, Username: strings.TrimSpace(fields[0]), IP: strings.TrimSpace(fields[8])}, nil
	}
	return Session{}, errors.New("无法解析在线状态响应")
}

func (s srunClient) Probe(ctx context.Context, c Config) (Session, error) {
	q := url.Values{"callback": {"domnet"}, "_": {strconv.FormatInt(time.Now().UnixMilli(), 10)}}
	if c.SourceIP != "" {
		q.Set("ip", c.SourceIP)
	}
	data, err := s.get(ctx, c, "/cgi-bin/rad_user_info", q)
	if err != nil {
		return Session{}, err
	}
	return parseSession(data)
}

func findIP(body string) string {
	for _, pattern := range []string{
		`(?i)<input[^>]*(?:id=["']user_ip["'][^>]*value=["']([^"']+)["']|value=["']([^"']+)["'][^>]*id=["']user_ip["'])`,
		`(?i)\bip\s*:\s*["']([^"']+)["']`,
		`(?i)"(?:client_ip|online_ip|user_ip)"\s*:\s*"([^"]+)"`,
	} {
		match := regexp.MustCompile(pattern).FindStringSubmatch(body)
		if len(match) > 1 {
			for _, value := range match[1:] {
				if net.ParseIP(value) != nil {
					return value
				}
			}
		}
	}
	return ""
}

func field(body []byte, name string) string {
	var d map[string]json.RawMessage
	if json.Unmarshal(unwrapJSON(body), &d) != nil {
		return ""
	}
	var s string
	if json.Unmarshal(d[name], &s) == nil {
		return s
	}
	var n json.Number
	if json.Unmarshal(d[name], &n) == nil {
		return n.String()
	}
	return ""
}

type srunInfo struct {
	Username string `json:"username"`
	Password string `json:"password"`
	IP       string `json:"ip"`
	ACID     string `json:"acid"`
	EncVer   string `json:"enc_ver"`
}

func loginParams(c Config, ip, token string) url.Values {
	info, _ := json.Marshal(srunInfo{c.Username, c.Password, ip, campusACID, "srun_bx1"})
	encoded := "{SRBX1}" + srunBase64(xencode(string(info), token))
	h := hmac.New(md5.New, []byte(token))
	h.Write([]byte(c.Password))
	digest := hex.EncodeToString(h.Sum(nil))
	sum := sha1.Sum([]byte(token + c.Username + token + digest + token + campusACID + token + ip + token + "200" + token + "1" + token + encoded))
	return url.Values{
		"callback": {"domnet"}, "action": {"login"}, "username": {c.Username}, "password": {"{MD5}" + digest},
		"info": {encoded}, "chksum": {hex.EncodeToString(sum[:])}, "ac_id": {campusACID}, "ip": {ip},
		"n": {"200"}, "type": {"1"}, "os": {"Linux"}, "name": {"Linux"}, "nas_ip": {""}, "double_stack": {"0"},
		"captchaVal": {""}, "ap_id": {""}, "ap_ip": {""}, "mac": {""}, "_": {strconv.FormatInt(time.Now().UnixMilli(), 10)},
	}
}

func (s srunClient) Login(ctx context.Context, c Config) error {
	if !c.configured() {
		return errors.New("请先配置校园账号和密码")
	}
	page, err := s.get(ctx, c, "/srun_portal_pc", url.Values{"ac_id": {campusACID}, "theme": {"pro"}})
	if err != nil {
		return err
	}
	ip := findIP(string(page))
	q := url.Values{"callback": {"domnet"}, "username": {c.Username}, "_": {strconv.FormatInt(time.Now().UnixMilli(), 10)}}
	if ip != "" {
		q.Set("ip", ip)
	}
	data, err := s.get(ctx, c, "/cgi-bin/get_challenge", q)
	if err != nil {
		return err
	}
	token := field(data, "challenge")
	if token == "" {
		return errors.New("认证服务器未返回 challenge")
	}
	if ip == "" {
		ip = field(data, "client_ip")
	}
	if ip == "" {
		ip = field(data, "online_ip")
	}
	if net.ParseIP(ip) == nil {
		return errors.New("认证服务器未返回有效客户端 IP")
	}
	data, err = s.get(ctx, c, "/cgi-bin/srun_portal", loginParams(c, ip, token))
	if err != nil {
		return err
	}
	status, code, message := field(data, "error"), field(data, "ecode"), field(data, "error_msg")
	if status == "ok" || (status == "" && field(data, "res") == "ok") {
		return nil
	}
	if message == "" {
		message = status
	}
	if strings.Contains(strings.ToLower(message), "captcha") || strings.Contains(message, "验证码") || strings.Contains(strings.ToLower(status), "captcha") {
		return errCaptcha
	}
	if message == "" {
		message = "服务器拒绝认证或响应格式未知"
	}
	// Only the error fields are retained, never a raw response or encrypted data.
	return errors.New(redact(code+": "+message, c))
}

func redact(message string, c Config) string {
	for _, secret := range []string{c.Password, c.Username} {
		if secret != "" {
			message = strings.ReplaceAll(message, secret, "[已隐藏]")
			message = strings.ReplaceAll(message, url.QueryEscape(secret), "[已隐藏]")
		}
	}
	message = strings.Join(strings.Fields(message), " ")
	if len(message) > 400 {
		message = message[:400] + "…"
	}
	return message
}
