package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSessionParsing(t *testing.T) {
	for _, body := range []string{
		`domnet({"error":"ok","user_name":"test-campus","online_ip":"192.0.2.82"})`,
		`test-campus,0,0,0,0,0,0,0,192.0.2.82,0`,
	} {
		s, err := parseSession([]byte(body))
		if err != nil || !s.Online || s.Username != "test-campus" {
			t.Fatal("valid online session rejected")
		}
	}
	for _, body := range []string{`not_online_error`, `domnet({"error":"not_online_error","online_ip":"192.0.2.82"})`} {
		s, err := parseSession([]byte(body))
		if err != nil || s.Online {
			t.Fatal("offline response treated as online")
		}
	}
	for _, body := range []string{`{"error":"login_error","user_name":"test-campus","online_ip":"192.0.2.82"}`, `{"error":"ok"}`, `<html>login</html>`} {
		s, err := parseSession([]byte(body))
		if err == nil || s.Online {
			t.Fatal("unconfirmed session treated as online")
		}
	}
	if findIP("no IP in this page") != "" {
		t.Fatal("must tolerate a page without IP")
	}
}

func TestSrunLoginUsesCampusProtocol(t *testing.T) {
	c := testConfig()
	requests := 0
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		switch r.URL.Path {
		case "/srun_portal_pc":
			if r.URL.Query().Get("ac_id") != "1" {
				t.Error("wrong campus AC ID")
			}
			fmt.Fprint(w, `var CONFIG={ip:"192.0.2.82"};`)
		case "/cgi-bin/get_challenge":
			if r.URL.Query().Get("username") != c.Username {
				t.Error("username must not get a carrier suffix")
			}
			fmt.Fprintf(w, `domnet({"challenge":"%s"})`, token)
		case "/cgi-bin/srun_portal":
			q := r.URL.Query()
			if q.Get("username") != c.Username || q.Get("ac_id") != "1" || q.Get("ip") != "192.0.2.82" || q.Get("action") != "login" {
				t.Error("incorrect campus parameters")
			}
			if q.Get("password") == c.Password || !strings.HasPrefix(q.Get("password"), "{MD5}") || !strings.HasPrefix(q.Get("info"), "{SRBX1}") || len(q.Get("chksum")) != 40 {
				t.Error("missing encrypted login fields")
			}
			fmt.Fprint(w, `domnet({"error":"ok","suc_msg":"login_ok"})`)
		default:
			t.Error("unexpected request")
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	if err := (srunClient{base: server.URL}).Login(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if requests != 3 {
		t.Fatalf("expected page/challenge/login; got %d", requests)
	}
}

func TestPortalErrorsNeverLeakQuery(t *testing.T) {
	c := testConfig()
	c.RequestTimeout = 1
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://elsewhere.invalid/?password=secret", http.StatusFound)
	}))
	s := srunClient{base: server.URL}
	_, err := s.get(context.Background(), c, "/test", loginParams(c, "192.0.2.82", "token-secret"))
	if err == nil || strings.Contains(err.Error(), "password=") {
		t.Fatal("redirect should be rejected without logging its URL")
	}
	server.Close()
	_, err = s.get(context.Background(), c, "/test", loginParams(c, "192.0.2.82", "token-secret"))
	if err == nil {
		t.Fatal("expected connection error")
	}
	for _, secret := range []string{c.Username, c.Password, "username=", "password=", "chksum=", "info="} {
		if strings.Contains(err.Error(), secret) {
			t.Fatal("network error leaked a sensitive URL")
		}
	}
}
