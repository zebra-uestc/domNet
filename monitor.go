package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const maxEvents = 200

type Event struct {
	Time    string `json:"time"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

type Status struct {
	State        string  `json:"state"`
	Online       bool    `json:"online"`
	Busy         bool    `json:"busy"`
	Message      string  `json:"message"`
	Session      Session `json:"session"`
	LastCheck    string  `json:"last_check,omitempty"`
	LastAuth     string  `json:"last_auth,omitempty"`
	LastSuccess  string  `json:"last_success,omitempty"`
	NextCheck    string  `json:"next_check,omitempty"`
	StorageError string  `json:"storage_error,omitempty"`
}

type PublicConfig struct {
	Interface      string `json:"interface"`
	SourceIP       string `json:"source_ip"`
	Username       string `json:"username"`
	PasswordSet    bool   `json:"password_set"`
	ProbeInterval  int    `json:"probe_interval"`
	RequestTimeout int    `json:"request_timeout"`
	LoginCooldown  int    `json:"login_cooldown"`
	AutoAuth       bool   `json:"auto_auth"`
	Source         string `json:"source"`
}

func publicConfig(c Config, override bool) PublicConfig {
	source := "environment"
	if override {
		source = "web"
	}
	return PublicConfig{c.Interface, c.SourceIP, c.Username, c.Password != "", c.ProbeInterval, c.RequestTimeout, c.LoginCooldown, c.AutoAuth, source}
}

type Snapshot struct {
	Status       Status       `json:"status"`
	Config       PublicConfig `json:"config"`
	Portal       string       `json:"portal"`
	ACID         string       `json:"ac_id"`
	InterfaceIPs []string     `json:"interface_ips"`
}

type configPatch struct {
	Interface      *string `json:"interface"`
	SourceIP       *string `json:"source_ip"`
	Username       *string `json:"username"`
	Password       *string `json:"password"`
	ProbeInterval  *int    `json:"probe_interval"`
	RequestTimeout *int    `json:"request_timeout"`
	LoginCooldown  *int    `json:"login_cooldown"`
	AutoAuth       *bool   `json:"auto_auth"`
}

type monitor struct {
	mu             sync.Mutex
	config         Config
	seed           Config
	override       bool
	revision       uint64
	status         Status
	events         []Event
	dir            string
	auth           Authenticator
	jobs           chan string
	cycleMu        sync.Mutex
	lastAttempt    time.Time
	captchaBlocked bool
}

func newMonitor(dir string, seed Config, auth Authenticator) (*monitor, error) {
	c, over, err := loadSettings(dir, seed)
	if err != nil {
		return nil, err
	}
	m := &monitor{config: c, seed: seed, override: over, dir: dir, auth: auth, jobs: make(chan string, 1), events: []Event{}, status: Status{State: "starting", Message: "等待首次检查"}}
	err = readJSON(filepath.Join(dir, "events.json"), &m.events)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("无法读取 events.json，请检查文件格式和权限")
	}
	if len(m.events) > maxEvents {
		m.events = m.events[len(m.events)-maxEvents:]
	}
	return m, nil
}

func nowString() string { return time.Now().Format(time.RFC3339) }

// Caller holds m.mu. Logs are bounded and contain only application messages,
// never HTTP query strings, credentials or response bodies.
func (m *monitor) eventLocked(level, message string) {
	message = redact(message, m.config)
	m.events = append(m.events, Event{nowString(), level, message})
	if len(m.events) > maxEvents {
		m.events = m.events[len(m.events)-maxEvents:]
	}
	log.Printf("[%s] %s", level, message)
	if err := writeJSON(filepath.Join(m.dir, "events.json"), m.events); err != nil {
		m.status.StorageError = "事件日志保存失败，请检查数据目录权限和可用空间"
		log.Print(m.status.StorageError)
	} else {
		m.status.StorageError = ""
	}
}

func (m *monitor) snapshot() Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	ips := []string{}
	if iface, err := net.InterfaceByName(m.config.Interface); err == nil {
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			if n, ok := addr.(*net.IPNet); ok && n.IP.To4() != nil {
				ips = append(ips, n.String())
			}
		}
	}
	return Snapshot{m.status, publicConfig(m.config, m.override), portalURL, campusACID, ips}
}

func (m *monitor) logs() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make([]Event, len(m.events))
	for i, event := range m.events {
		result[len(m.events)-1-i] = event
	}
	return result
}

func (m *monitor) update(p configPatch) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.config
	if p.Interface != nil {
		c.Interface = *p.Interface
	}
	if p.SourceIP != nil {
		c.SourceIP = *p.SourceIP
	}
	if p.Username != nil {
		c.Username = *p.Username
	}
	// An empty password means keep the saved password. Changing the account
	// requires its password, avoiding accidental use of the previous account's.
	if p.Password != nil && *p.Password != "" {
		c.Password = *p.Password
	}
	if c.Username != m.config.Username && (p.Password == nil || *p.Password == "") {
		return errors.New("更换账号时请同时填写该账号的密码")
	}
	if p.ProbeInterval != nil {
		c.ProbeInterval = *p.ProbeInterval
	}
	if p.RequestTimeout != nil {
		c.RequestTimeout = *p.RequestTimeout
	}
	if p.LoginCooldown != nil {
		c.LoginCooldown = *p.LoginCooldown
	}
	if p.AutoAuth != nil {
		c.AutoAuth = *p.AutoAuth
	}
	if err := c.validate(); err != nil {
		return err
	}
	if !c.configured() {
		return errors.New("请填写校园账号和密码")
	}
	if err := writeJSON(filepath.Join(m.dir, "settings.json"), c); err != nil {
		return errors.New("配置保存失败，请检查数据目录权限和可用空间")
	}
	m.config = c
	m.override = true
	m.revision++
	m.captchaBlocked = false
	m.status = Status{State: "pending", Message: "配置已保存，等待重新检查"}
	m.eventLocked("info", "WebUI 配置已保存并生效")
	m.wakeLocked()
	return nil
}

func (m *monitor) reset() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.seed.validate(); err != nil {
		return fmt.Errorf("环境变量配置无效: %w", err)
	}
	if err := os.Remove(filepath.Join(m.dir, "settings.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("无法移除配置覆盖文件")
	}
	m.config = m.seed
	m.override = false
	m.revision++
	m.captchaBlocked = false
	m.status = Status{State: "pending", Message: "已恢复本次启动时的环境变量配置"}
	m.eventLocked("info", "已清除 WebUI 覆盖，恢复环境变量配置")
	m.wakeLocked()
	return nil
}

func (m *monitor) wakeLocked() {
	select {
	case m.jobs <- "auto":
	default:
	}
}

func (m *monitor) enqueue(kind string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.status.Busy {
		return false
	}
	select {
	case m.jobs <- kind:
		return true
	default:
		return false
	}
}

func (m *monitor) cycle(ctx context.Context, kind string) {
	m.cycleMu.Lock()
	defer m.cycleMu.Unlock()
	m.mu.Lock()
	c, revision := m.config, m.revision
	m.status.Busy = true
	m.status.NextCheck = ""
	previous := m.status.State
	blocked := m.captchaBlocked
	m.mu.Unlock()
	state, message := "offline", "有线会话未认证"
	session := Session{}
	var lastAuth, lastSuccess string
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if revision != m.revision {
			return
		} // Don't publish a result for obsolete settings.
		m.status.Busy = false
		m.status.State = state
		m.status.Message = redact(message, c)
		m.status.Online = state == "online"
		m.status.Session = session
		m.status.LastCheck = nowString()
		m.status.NextCheck = time.Now().Add(time.Duration(c.ProbeInterval) * time.Second).Format(time.RFC3339)
		if lastAuth != "" {
			m.status.LastAuth = lastAuth
		}
		if lastSuccess != "" {
			m.status.LastSuccess = lastSuccess
		}
		m.captchaBlocked = blocked
		if state != previous || lastAuth != "" {
			level := "info"
			if state == "error" || state == "captcha" || state == "mismatch" {
				level = "warn"
			}
			m.eventLocked(level, message)
		}
	}()
	if !c.configured() {
		state = "unconfigured"
		message = "请在设置中填写校园账号和密码"
		return
	}
	var err error
	session, err = m.auth.Probe(ctx, c)
	if err != nil {
		state = "error"
		message = err.Error()
		return
	}
	if session.Online && kind != "login" {
		if session.Username != c.Username {
			state = "mismatch"
			message = "当前在线账号与配置账号不同；请在原认证页退出旧账号后重新认证"
			return
		}
		state = "online"
		message = "校园网已认证"
		return
	}
	if kind == "check" || (!c.AutoAuth && kind != "login") {
		return
	}
	if blocked && kind != "login" {
		state = "captcha"
		message = errCaptcha.Error()
		return
	}
	if time.Since(m.lastAttempt) < time.Duration(c.LoginCooldown)*time.Second {
		message = "认证冷却中，请稍后重试"
		return
	}
	m.lastAttempt = time.Now()
	lastAuth = nowString()
	m.mu.Lock()
	if revision != m.revision {
		m.mu.Unlock()
		return
	}
	m.status.LastAuth = lastAuth
	m.status.Message = "正在认证校园账号"
	m.eventLocked("info", "开始校园网认证")
	m.mu.Unlock()
	if err = m.auth.Login(ctx, c); err != nil {
		state = "error"
		message = err.Error()
		if errors.Is(err, errCaptcha) {
			state = "captcha"
			blocked = true
		}
		return
	}
	blocked = false
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				state = "error"
				message = "操作已取消"
				return
			case <-time.After(time.Second):
			}
		}
		session, err = m.auth.Probe(ctx, c)
		if err == nil && session.Online {
			if session.Username != c.Username {
				state = "mismatch"
				message = "服务器仍返回其他账号的在线会话，未确认新账号认证成功"
				return
			}
			state = "online"
			message = "认证成功，已复核有线在线会话"
			lastSuccess = nowString()
			return
		}
	}
	state = "error"
	message = "登录请求已接受，但尚未确认有线会话在线"
	if err != nil {
		message = err.Error()
	}
}

func (m *monitor) run(ctx context.Context) {
	m.cycle(ctx, "auto")
	for {
		m.mu.Lock()
		interval := time.Duration(m.config.ProbeInterval) * time.Second
		m.mu.Unlock()
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case kind := <-m.jobs:
			timer.Stop()
			m.cycle(ctx, kind)
		case <-timer.C:
			m.cycle(ctx, "auto")
		}
	}
}
