package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/routegate/routegate/agent/internal/tasks"
)

func TestHeldRemovalClaimRequiresExactStatusAndDeadline(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
		ok         bool
	}{
		{"empty", `{}`, 200, true},
		{"recovery challenge", `{"recoveryChallenge":{}}`, 200, false},
		{"unexpected success", `{}`, 202, false},
		{"missing deadline", `{"task":{"id":"untrusted"}}`, 200, false},
		{"expired", `{"task":{"deliveryExpiresAt":"2000-01-01T00:00:00Z"}}`, 200, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Method != "POST" || r.URL.Path != heldRemovalPath+"claim" || r.Header.Get("Authorization") != "Bearer fixture" {
					t.Error("unexpected exchange request")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			report, err := New(srv.URL).ProcessHeldRemoval(context.Background(), "fixture", tasks.CredentialRemovalExecutor{})
			if (err == nil) != tc.ok || report != nil || calls != 1 {
				t.Fatalf("claim result: err=%v calls=%d", err, calls)
			}
		})
	}
}

func TestHeldRemovalAcknowledgementRequires204(t *testing.T) {
	for _, status := range []int{200, 202, 204} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
		err := New(srv.URL).doJSONExpect(context.Background(), http.MethodPost, heldRemovalPath+"fixture/result", "fixture", nil, nil, http.StatusNoContent)
		srv.Close()
		if (err == nil) != (status == 204) {
			t.Fatalf("status %d: %v", status, err)
		}
	}
}

func TestHeldRemovalRecoveryApprovalRefusesUnexpectedResponse(t *testing.T) {
	const jobID = "00112233-4455-4677-8899-aabbccddeeff"
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"no approval", 204, "", ""},
		{"unexpected successful status", 202, "", "credential removal recovery approval unavailable"},
		{"oversized response", 200, strings.Repeat(" ", 16*1024+1), "credential removal recovery approval unavailable"},
		{"wrong job", 200, `{"decision":{"jobId":"other"}}`, "credential removal recovery approval job mismatch"},
		{"unsigned decision", 200, `{"decision":{"jobId":"` + jobID + `"}}`, "credential removal recovery observation refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != heldRemovalPath+jobID+"/recovery-approval" ||
					r.Header.Get("Authorization") != "Bearer fixture" {
					t.Error("unexpected recovery exchange request")
				}
				w.WriteHeader(tc.status)
				if tc.body != "" {
					_, _ = w.Write([]byte(tc.body))
				}
			}))
			defer srv.Close()
			got, err := New(srv.URL).ObserveHeldRemovalRecovery(context.Background(), "fixture", jobID, tasks.RemovalRecoveryObserver{})
			var actual string
			if err != nil {
				actual = err.Error()
			}
			if got != nil || actual != tc.want {
				t.Fatalf("recovery exchange returned lease=%t err=%q", got != nil, actual)
			}
		})
	}
}

func TestRemovalRunnerClientRequiresHTTPSWithoutRedirects(t *testing.T) {
	cleartext := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("protected client sent a cleartext request")
	}))
	defer cleartext.Close()
	if err := NewWithRequiredHTTPS(cleartext.URL).doJSON(context.Background(), http.MethodPost,
		"/api/v1/agent/heartbeat", "test-token", nil, nil); err == nil {
		t.Fatal("cleartext Manager request accepted")
	}
	manager := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Error("missing initial HTTPS authorization")
		}
		http.Redirect(w, r, cleartext.URL, http.StatusTemporaryRedirect)
	}))
	defer manager.Close()
	c := NewWithRequiredHTTPS(manager.URL)
	c.httpClient.Transport = manager.Client().Transport
	if err := c.doJSON(context.Background(), http.MethodPost, "/api/v1/agent/heartbeat",
		"test-token", nil, nil); err == nil {
		t.Fatal("redirect treated as successful heartbeat")
	}
}
