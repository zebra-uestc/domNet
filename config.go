package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const portalURL = "http://10.253.0.237"
const campusACID = "1"

// Config contains the small set of settings editable in the WebUI. Password is
// serialized only to the private local file, never returned by the API.
type Config struct {
	Interface      string `json:"interface"`
	SourceIP       string `json:"source_ip"`
	Username       string `json:"username"`
	Password       string `json:"password"`
	ProbeInterval  int    `json:"probe_interval"`
	RequestTimeout int    `json:"request_timeout"`
	LoginCooldown  int    `json:"login_cooldown"`
	AutoAuth       bool   `json:"auto_auth"`
}

func defaultConfig() Config {
	return Config{Interface: "enp3s0", ProbeInterval: 30, RequestTimeout: 8, LoginCooldown: 60, AutoAuth: true}
}

// Read dotenv as data, not shell code. Process environment has higher priority.
// Quotes delimit a whole value; $, backticks, # and backslashes stay literal.
func readEnvFile(path string) (map[string]string, error) {
	values := map[string]string{}
	if path == "" {
		return values, nil
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return values, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(io.LimitReader(f, 1<<20))
	for n := 1; scanner.Scan(); n++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, value, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !ok || key == "" {
			return nil, fmt.Errorf("env file line %d: expected KEY=value", n)
		}
		value = strings.TrimSpace(value)
		if len(value) > 0 && (value[0] == '\'' || value[0] == '"') {
			if len(value) < 2 || value[len(value)-1] != value[0] {
				return nil, fmt.Errorf("env file line %d: unclosed quote", n)
			}
			value = value[1 : len(value)-1]
		}
		values[key] = value
	}
	return values, scanner.Err()
}

func envLookup(file map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		if value, ok := os.LookupEnv(key); ok {
			return value, true
		}
		value, ok := file[key]
		return value, ok
	}
}

func configFromEnv(lookup func(string) (string, bool)) (Config, error) {
	c := defaultConfig()
	for key, dst := range map[string]*string{
		"DOMNET_INTERFACE": &c.Interface, "DOMNET_SOURCE_IP": &c.SourceIP,
		"DOMNET_CAMPUS_USERNAME": &c.Username, "DOMNET_CAMPUS_PASSWORD": &c.Password,
	} {
		if v, ok := lookup(key); ok {
			*dst = v
		}
	}
	for key, dst := range map[string]*int{
		"DOMNET_PROBE_INTERVAL": &c.ProbeInterval, "DOMNET_REQUEST_TIMEOUT": &c.RequestTimeout,
		"DOMNET_LOGIN_COOLDOWN": &c.LoginCooldown,
	} {
		if v, ok := lookup(key); ok {
			n, err := strconv.Atoi(v)
			if err != nil {
				return c, fmt.Errorf("%s must be an integer", key)
			}
			*dst = n
		}
	}
	if v, ok := lookup("DOMNET_AUTO_AUTH"); ok {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return c, errors.New("DOMNET_AUTO_AUTH must be true or false")
		}
		c.AutoAuth = b
	}
	c.Username = strings.TrimSpace(c.Username)
	return c, nil
}

func (c Config) validate() error {
	if c.Interface == "" || len(c.Interface) > 15 || strings.ContainsAny(c.Interface, "/ \t\r\n\x00") {
		return errors.New("接口名称无效")
	}
	if c.SourceIP != "" {
		ip := net.ParseIP(c.SourceIP)
		if ip == nil || ip.To4() == nil {
			return errors.New("源地址必须是 IPv4 地址，DHCP 时请留空")
		}
	}
	if len(c.Username) > 128 || strings.ContainsAny(c.Username, "\r\n\x00") {
		return errors.New("账号格式无效")
	}
	if len(c.Password) > 1024 {
		return errors.New("密码过长")
	}
	if c.ProbeInterval < 5 || c.ProbeInterval > 3600 {
		return errors.New("检查间隔应为 5–3600 秒")
	}
	if c.RequestTimeout < 1 || c.RequestTimeout > 60 {
		return errors.New("请求超时应为 1–60 秒")
	}
	if c.LoginCooldown < 10 || c.LoginCooldown > 3600 {
		return errors.New("认证冷却时间应为 10–3600 秒")
	}
	return nil
}

func (c Config) configured() bool { return c.Username != "" && c.Password != "" }

// Replace the complete small file atomically, preserving mode 0600 even when
// an existing file was less restrictive. A failed write leaves the old file.
func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".domnet-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(append(data, '\n')); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func readJSON(path string, dst any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 1<<20))
	d.DisallowUnknownFields()
	if err = d.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err = d.Decode(&extra); err != io.EOF {
		return errors.New("invalid trailing JSON")
	}
	return nil
}

func loadSettings(dir string, seed Config) (Config, bool, error) {
	c := seed
	err := readJSON(filepath.Join(dir, "settings.json"), &c)
	if errors.Is(err, os.ErrNotExist) {
		return seed, false, seed.validate()
	}
	if err != nil {
		return seed, false, errors.New("无法读取 settings.json，请检查文件格式和权限")
	}
	if err = c.validate(); err != nil {
		return c, true, err
	}
	return c, true, nil
}
