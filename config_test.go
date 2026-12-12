package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testConfig() Config {
	c := defaultConfig()
	c.Interface = "lo"
	c.Username = "test-campus"
	c.Password = "test-campus-password"
	return c
}

func TestEnvFileAndProcessPrecedence(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	content := "# comment\nDOMNET_CAMPUS_USERNAME=file-user\nDOMNET_CAMPUS_PASSWORD='literal$with#characters`and\\slashes'\nDOMNET_AUTO_AUTH=false\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	values, err := readEnvFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOMNET_CAMPUS_USERNAME", "process-user")
	c, err := configFromEnv(envLookup(values))
	if err != nil {
		t.Fatal(err)
	}
	if c.Username != "process-user" || c.Password != "literal$with#characters`and\\slashes" || c.AutoAuth {
		t.Fatal("dotenv must remain literal and process environment must win")
	}
	if _, err = readEnvFile(path + "-missing"); err != nil {
		t.Fatal(err)
	}
}

func TestSettingsOverrideAndReset(t *testing.T) {
	dir := t.TempDir()
	seed := testConfig()
	m, err := newMonitor(dir, seed, &fakeAuth{})
	if err != nil {
		t.Fatal(err)
	}
	if m.snapshot().Config.Source != "environment" {
		t.Fatal("first launch should use environment")
	}
	user, pass := "web-user", "web-password-value"
	interval := 45
	if err = m.update(configPatch{Username: &user, Password: &pass, ProbeInterval: &interval}); err != nil {
		t.Fatal(err)
	}
	changedSeed := seed
	changedSeed.Username = "changed-env"
	changedSeed.Password = "changed-env-password"
	restarted, err := newMonitor(dir, changedSeed, &fakeAuth{})
	if err != nil {
		t.Fatal(err)
	}
	if restarted.config.Username != user || restarted.config.Password != pass || restarted.config.ProbeInterval != 45 || !restarted.override {
		t.Fatal("saved WebUI config must win after restart")
	}
	info, err := os.Stat(filepath.Join(dir, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatal("credentials file must be private")
	}
	blank := ""
	if err = restarted.update(configPatch{Password: &blank}); err != nil {
		t.Fatal(err)
	}
	if restarted.config.Password != pass {
		t.Fatal("blank password must preserve saved value")
	}
	nextUser := "other-account"
	if err = restarted.update(configPatch{Username: &nextUser}); err == nil {
		t.Fatal("switching account requires a new password")
	}
	if err = restarted.reset(); err != nil {
		t.Fatal(err)
	}
	again, err := newMonitor(dir, changedSeed, &fakeAuth{})
	if err != nil {
		t.Fatal(err)
	}
	if again.config.Username != "changed-env" || again.override {
		t.Fatal("reset must restore startup environment and remove override")
	}
}

func TestRejectedConfigDoesNotChangeState(t *testing.T) {
	dir := t.TempDir()
	m, err := newMonitor(dir, testConfig(), &fakeAuth{})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	if err = m.update(configPatch{ProbeInterval: &n}); err == nil {
		t.Fatal("zero interval must be rejected")
	}
	if m.config.ProbeInterval != 30 || m.override {
		t.Fatal("invalid settings changed state")
	}
	// A directory at the destination makes atomic rename fail.
	if err = os.Mkdir(filepath.Join(dir, "settings.json"), 0700); err != nil {
		t.Fatal(err)
	}
	n = 50
	if err = m.update(configPatch{ProbeInterval: &n}); err == nil {
		t.Fatal("storage failure must be reported")
	}
	if m.config.ProbeInterval != 30 || m.override {
		t.Fatal("failed persistence changed live config")
	}
}

func TestCorruptSettingsAreNotSilentlyDiscarded(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "settings.json"), []byte("not-json"), 0600)
	if _, err := newMonitor(dir, testConfig(), &fakeAuth{}); err == nil {
		t.Fatal("must report corrupt settings instead of using another account")
	}
}

func TestConfigValidation(t *testing.T) {
	for _, mutate := range []func(*Config){
		func(c *Config) { c.Interface = "bad/name" }, func(c *Config) { c.SourceIP = "not-ip" },
		func(c *Config) { c.RequestTimeout = -1 }, func(c *Config) { c.LoginCooldown = 0 },
		func(c *Config) { c.Username = "user\nname" },
	} {
		c := testConfig()
		mutate(&c)
		if c.validate() == nil {
			t.Fatal("invalid settings accepted")
		}
	}
}

func TestLogsBoundedPrivateAndPersistent(t *testing.T) {
	dir := t.TempDir()
	m, err := newMonitor(dir, testConfig(), &fakeAuth{})
	if err != nil {
		t.Fatal(err)
	}
	// Prime a full history so one event exercises retention without 200 fsyncs.
	m.events = make([]Event, maxEvents)
	m.mu.Lock()
	m.eventLocked("warn", "failed for "+m.config.Username+" with "+m.config.Password)
	m.mu.Unlock()
	restarted, err := newMonitor(dir, testConfig(), &fakeAuth{})
	if err != nil {
		t.Fatal(err)
	}
	if len(restarted.logs()) != maxEvents {
		t.Fatal("logs must be bounded and survive restart")
	}
	data, err := os.ReadFile(filepath.Join(dir, "events.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), m.config.Password) || strings.Contains(string(data), m.config.Username) {
		t.Fatal("credential leaked to disk log")
	}
	info, _ := os.Stat(filepath.Join(dir, "events.json"))
	if info.Mode().Perm() != 0600 {
		t.Fatal("event log must be private")
	}
}
