package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/routegate/routegate/agent/internal/config"
	"github.com/routegate/routegate/agent/internal/systeminfo"
	"github.com/routegate/routegate/agent/internal/traffic"
)

func TestRegisterSendsVersionAndProtocol(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/register" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		var request struct {
			AgentVersion    string `json:"agentVersion"`
			ProtocolVersion int    `json:"protocolVersion"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if request.AgentVersion != "dev" || request.ProtocolVersion != 1 {
			t.Fatalf("unexpected version payload: %+v", request)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"agentId":"agent-1","serverId":"server-1","agentToken":"rg_agent_secret"}`))
	}))
	defer server.Close()

	client := New(server.URL)
	_, err := client.Register(context.Background(), config.Config{RegistrationToken: "rg_reg_secret"}, systeminfo.Info{
		AgentVersion:    "dev",
		ProtocolVersion: 1,
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
}

func TestHeartbeatSendsVersionProtocolAndRuntimeMetrics(t *testing.T) {
	collectedAt := time.Date(2026, time.August, 11, 0, 0, 0, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/heartbeat" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		var request struct {
			AgentVersion    string                     `json:"agentVersion"`
			ProtocolVersion int                        `json:"protocolVersion"`
			Capabilities    map[string]json.RawMessage `json:"capabilities"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if request.AgentVersion != "dev" || request.ProtocolVersion != 1 {
			t.Fatalf("unexpected version payload: %+v", request)
		}
		var metrics systeminfo.RuntimeMetrics
		if err := json.Unmarshal(request.Capabilities["runtimeMetrics"], &metrics); err != nil {
			t.Fatalf("decode runtime metrics: %v", err)
		}
		if metrics.Load1 != 0.42 || metrics.LogicalCPUs != 4 || !metrics.CollectedAt.Equal(collectedAt) {
			t.Fatalf("unexpected runtime metrics: %+v", metrics)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"agentId":"agent-1","serverId":"server-1","serverStatus":"active"}`))
	}))
	defer server.Close()

	client := New(server.URL)
	_, err := client.Heartbeat(context.Background(), "rg_agent_secret", systeminfo.Info{
		AgentVersion:    "dev",
		ProtocolVersion: 1,
		Capabilities:    map[string]any{"systemctl": true},
		RuntimeMetrics: &systeminfo.RuntimeMetrics{
			Load1: 0.42, Load5: 0.25, Load15: 0.17, LogicalCPUs: 4, CollectedAt: collectedAt,
		},
	})
	if err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
}

func TestAdvertisedCapabilitiesIncludeManagerCertificateDiagnostic(t *testing.T) {
	capabilities := advertisedCapabilities(systeminfo.Info{Capabilities: map[string]any{}})
	profiles, ok := capabilities["diagnosticProfiles"].([]string)
	if !ok {
		t.Fatalf("diagnosticProfiles = %#v, want []string", capabilities["diagnosticProfiles"])
	}
	found := false
	for _, profile := range profiles {
		if profile == "manager_certificate" {
			found = true
		}
	}
	if !found {
		t.Fatalf("manager certificate diagnostic is not advertised: %+v", profiles)
	}
	maintenance, ok := capabilities["maintenanceOperations"].([]string)
	if !ok || len(maintenance) != 3 {
		t.Fatalf("maintenanceOperations = %#v, want three typed operations", capabilities["maintenanceOperations"])
	}
}

func TestNextTaskDecodesRenderedConfigLargerThanErrorBodyLimit(t *testing.T) {
	padding := strings.Repeat("x", errorResponseBodyLimit*2)
	renderedConfig := json.RawMessage(`{"metadata":{"vpnCores":[{"core":"sing-box","protocol":"vless","transport":"tcp","security":"reality"}]},"singBox":{"inbounds":[{"type":"vless","padding":"` + padding + `"}]}}`)
	if len(renderedConfig) <= errorResponseBodyLimit {
		t.Fatalf("test rendered config is too small: %d", len(renderedConfig))
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/agent/tasks/next" {
			t.Fatalf("unexpected next-task request: %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"task": map[string]any{
				"id":              "job-1",
				"kind":            "config_apply",
				"serverId":        "server-1",
				"agentId":         "agent-1",
				"configVersionId": "version-1",
				"status":          "in_progress",
				"renderedConfig":  renderedConfig,
			},
		}); err != nil {
			t.Fatalf("encode next task response: %v", err)
		}
	}))
	defer server.Close()

	client := New(server.URL)
	task, err := client.NextTask(context.Background(), "agent-token")
	if err != nil {
		t.Fatalf("next task: %v", err)
	}
	if task == nil {
		t.Fatal("expected task")
	}
	if len(task.RenderedConfig) != len(renderedConfig) {
		t.Fatalf("rendered config length = %d, want %d", len(task.RenderedConfig), len(renderedConfig))
	}
}

func TestCompleteTaskRetriesTransientManagerFailure(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/tasks/job-1/result" {
			t.Fatalf("unexpected completion request: %s %s", r.Method, r.URL.Path)
		}
		if attempts == 1 {
			http.Error(w, "temporary manager failure", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	client := New(server.URL)
	if err := client.CompleteTaskSucceeded(context.Background(), "agent-token", "job-1", map[string]any{"stage": "succeeded"}); err != nil {
		t.Fatalf("complete task: %v", err)
	}
	if attempts != 2 {
		t.Fatalf("completion attempts = %d, want 2", attempts)
	}
}

func TestCompleteTaskTreatsNotFoundAfterUncertainAttemptAsAcknowledged(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts == 1 {
			http.Error(w, "gateway lost the acknowledgement", http.StatusBadGateway)
			return
		}
		http.Error(w, "task not found", http.StatusNotFound)
	}))
	defer server.Close()

	client := New(server.URL)
	if err := client.CompleteTaskSucceeded(context.Background(), "agent-token", "job-2", nil); err != nil {
		t.Fatalf("complete task after uncertain acknowledgement: %v", err)
	}
	if attempts != 2 {
		t.Fatalf("completion attempts = %d, want 2", attempts)
	}
}

func TestCompleteTaskRejectsInitialNotFound(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "task not found", http.StatusNotFound)
	}))
	defer server.Close()

	client := New(server.URL)
	err := client.CompleteTaskSucceeded(context.Background(), "agent-token", "missing-job", nil)
	if err == nil {
		t.Fatal("expected initial 404 completion to fail")
	}
	if !strings.Contains(err.Error(), "status 404") {
		t.Fatalf("unexpected completion error: %v", err)
	}
}

func TestReportTrafficUsageSendsEvents(t *testing.T) {
	observedAt := time.Date(2026, time.June, 25, 10, 0, 0, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("expected POST, got %s", r.Method)
		}
		if r.URL.Path != "/api/v1/agent/traffic-usage" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer agent-token" {
			t.Fatalf("unexpected authorization header: %q", r.Header.Get("Authorization"))
		}

		var request struct {
			Events []traffic.UsageEvent `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if len(request.Events) != 1 {
			t.Fatalf("expected one event, got %d", len(request.Events))
		}
		if request.Events[0].VPNAccountID != "account-1" || request.Events[0].RxBytes != 128 || request.Events[0].TxBytes != 256 {
			t.Fatalf("unexpected traffic event: %+v", request.Events[0])
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"agentId":"agent-1","serverId":"server-1","accepted":1}`))
	}))
	defer server.Close()

	client := New(server.URL)
	response, err := client.ReportTrafficUsage(context.Background(), "agent-token", []traffic.UsageEvent{{
		VPNAccountID: "account-1",
		RxBytes:      128,
		TxBytes:      256,
		ObservedAt:   observedAt,
	}})
	if err != nil {
		t.Fatalf("report traffic usage: %v", err)
	}
	if !response.OK || response.Accepted != 1 || response.AgentID != "agent-1" || response.ServerID != "server-1" {
		t.Fatalf("unexpected response: %+v", response)
	}
}

func TestReportTrafficUsageSkipsEmptyEvents(t *testing.T) {
	client := New("http://127.0.0.1:1")

	response, err := client.ReportTrafficUsage(context.Background(), "agent-token", nil)
	if err != nil {
		t.Fatalf("report empty traffic usage: %v", err)
	}
	if !response.OK || response.Accepted != 0 {
		t.Fatalf("unexpected response: %+v", response)
	}
}
