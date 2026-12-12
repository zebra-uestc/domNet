package main

import (
	"context"
	"errors"
	"testing"
)

type fakeAuth struct {
	probes     int
	logins     int
	onlineAt   int
	onlineUser string
	loginError error
	probeError error
	entered    chan struct{}
	release    chan struct{}
}

func (f *fakeAuth) Probe(ctx context.Context, c Config) (Session, error) {
	f.probes++
	if f.entered != nil {
		close(f.entered)
		f.entered = nil
		select {
		case <-f.release:
		case <-ctx.Done():
			return Session{}, ctx.Err()
		}
	}
	if f.probeError != nil {
		return Session{}, f.probeError
	}
	if f.onlineAt > 0 && f.probes >= f.onlineAt {
		user := c.Username
		if f.onlineUser != "" {
			user = f.onlineUser
		}
		return Session{Online: true, Username: user, IP: "192.0.2.82"}, nil
	}
	return Session{}, nil
}
func (f *fakeAuth) Login(_ context.Context, _ Config) error { f.logins++; return f.loginError }

func TestMonitorAuthenticationOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name, kind, state string
		auth              fakeAuth
		auto              bool
		logins            int
	}{
		{"already online", "auto", "online", fakeAuth{onlineAt: 1}, true, 0},
		{"delayed session", "auto", "online", fakeAuth{onlineAt: 3}, true, 1},
		{"accepted but offline", "auto", "error", fakeAuth{}, true, 1},
		{"different account", "auto", "mismatch", fakeAuth{onlineAt: 1, onlineUser: "another-account"}, true, 0},
		{"login wrong session", "login", "mismatch", fakeAuth{onlineAt: 2, onlineUser: "another-account"}, true, 1},
		{"monitor only", "auto", "offline", fakeAuth{}, false, 0},
		{"check only", "check", "offline", fakeAuth{}, true, 0},
		{"manual ignores auto switch", "login", "online", fakeAuth{onlineAt: 2}, false, 1},
		{"network unavailable", "auto", "error", fakeAuth{probeError: errors.New("network unavailable")}, true, 0},
		{"captcha required", "auto", "captcha", fakeAuth{loginError: errCaptcha}, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testConfig()
			c.AutoAuth = tc.auto
			m, err := newMonitor(t.TempDir(), c, &tc.auth)
			if err != nil {
				t.Fatal(err)
			}
			m.cycle(context.Background(), tc.kind)
			snapshot := m.snapshot()
			if snapshot.Status.State != tc.state || snapshot.Status.Busy || tc.auth.logins != tc.logins {
				t.Fatalf("state=%s busy=%v logins=%d", snapshot.Status.State, snapshot.Status.Busy, tc.auth.logins)
			}
			if snapshot.Status.Online != (tc.state == "online") {
				t.Fatal("online flag inconsistent")
			}
			if tc.state == "captcha" {
				m.cycle(context.Background(), "auto")
				if tc.auth.logins != 1 {
					t.Fatal("captcha must stop automatic authentication retries")
				}
			}
		})
	}
}

func TestMonitorCooldownAndConfigurationGeneration(t *testing.T) {
	auth := &fakeAuth{loginError: errors.New("denied")}
	m, err := newMonitor(t.TempDir(), testConfig(), auth)
	if err != nil {
		t.Fatal(err)
	}
	m.cycle(context.Background(), "auto")
	m.cycle(context.Background(), "login")
	if auth.logins != 1 {
		t.Fatal("manual requests must respect login cooldown")
	}
	entered, release := make(chan struct{}), make(chan struct{})
	auth = &fakeAuth{onlineAt: 1, entered: entered, release: release}
	m.auth = auth
	done := make(chan struct{})
	go func() { m.cycle(context.Background(), "check"); close(done) }()
	<-entered
	if m.enqueue("login") {
		t.Fatal("must not queue manual login while an operation is active")
	}
	user, pass := "new-user", "new-user-password"
	if err = m.update(configPatch{Username: &user, Password: &pass}); err != nil {
		t.Fatal(err)
	}
	close(release)
	<-done
	if m.snapshot().Status.State != "pending" {
		t.Fatal("old result overwrote new config status")
	}
}
