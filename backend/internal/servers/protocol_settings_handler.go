package servers

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/routegate/routegate/backend/internal/httpx"
	"github.com/routegate/routegate/backend/internal/platform"
	wgcredentials "github.com/routegate/routegate/backend/internal/wireguard"
)

const (
	realityShortIDBytes = 8
)

type protocolSettingsRepository interface {
	GetProtocolSettings(context.Context, string) (ProtocolSettings, error)
	UpdateProtocolSettings(context.Context, string, UpdateProtocolSettingsInput) (ProtocolSettings, error)
	UpdateRealityKeypair(context.Context, string, UpdateRealityKeypairInput) (ProtocolSettings, error)
	ConfigureRecommendedReality(context.Context, string, RecommendedRealityInput) (ProtocolSettings, error)
	ConfigureRecommendedWireGuard(context.Context, string, UpdateWireGuardKeypairInput) (ProtocolSettings, error)
}

func (h *Handler) GetProtocolSettings(w http.ResponseWriter, r *http.Request) {
	repository, ok := h.protocolSettingsRepository()
	if !ok {
		h.databaseError(w, "get protocol settings repository", errors.New("protocol settings repository is unavailable"))
		return
	}

	settings, err := repository.GetProtocolSettings(r.Context(), r.PathValue("server_id"))
	if errors.Is(err, pgx.ErrNoRows) {
		writeServerNotFound(w)
		return
	}
	if err != nil {
		h.databaseError(w, "get protocol settings", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, newProtocolSettingsResponse(settings))
}

func (h *Handler) UpdateProtocolSettings(w http.ResponseWriter, r *http.Request) {
	repository, ok := h.protocolSettingsRepository()
	if !ok {
		h.databaseError(w, "get protocol settings repository", errors.New("protocol settings repository is unavailable"))
		return
	}

	var request UpdateProtocolSettingsRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		writeInvalidRequest(w, "Request body must be valid JSON.")
		return
	}

	trimStringPointer(request.VLESSFlow)
	trimStringPointer(request.VLESSNetwork)
	trimStringPointer(request.Protocol)
	trimStringPointer(request.RealityPublicKey)
	trimStringPointer(request.RealityShortID)
	trimStringPointer(request.RealityServerName)
	trimStringPointer(request.WireGuardAddress)
	trimStringPointer(request.WireGuardDNS)
	trimStringPointer(request.Hysteria2Domain)
	trimStringPointer(request.Hysteria2ACMEEmail)
	trimStringPointer(request.Hysteria2MasqueradeURL)
	if request.Protocol != nil {
		*request.Protocol = strings.ToLower(*request.Protocol)
	}
	if request.VLESSNetwork != nil {
		*request.VLESSNetwork = strings.ToLower(*request.VLESSNetwork)
	}

	input := UpdateProtocolSettingsInput{
		Protocol:               request.Protocol,
		VLESSPort:              request.VLESSPort,
		VLESSFlow:              request.VLESSFlow,
		VLESSNetwork:           request.VLESSNetwork,
		RealityPublicKey:       request.RealityPublicKey,
		RealityShortID:         request.RealityShortID,
		RealityServerName:      request.RealityServerName,
		WireGuardPort:          request.WireGuardPort,
		WireGuardAddress:       request.WireGuardAddress,
		WireGuardDNS:           request.WireGuardDNS,
		Hysteria2Port:          request.Hysteria2Port,
		Hysteria2Domain:        request.Hysteria2Domain,
		Hysteria2ACMEEmail:     request.Hysteria2ACMEEmail,
		Hysteria2MasqueradeURL: request.Hysteria2MasqueradeURL,
		ShadowsocksPort:        request.ShadowsocksPort,
		MTProtoPort:            request.MTProtoPort,
	}
	if err := validateProtocolSettingsInput(input); err != nil {
		writeInvalidRequest(w, err.Error())
		return
	}

	serverID := r.PathValue("server_id")
	realityServerNameChanged := request.RealityServerName != nil && *request.RealityServerName != ""
	if request.Protocol != nil || request.Hysteria2Domain != nil || realityServerNameChanged {
		server, err := h.servers.GetServerByID(r.Context(), serverID)
		if errors.Is(err, pgx.ErrNoRows) {
			writeServerNotFound(w)
			return
		}
		if err != nil {
			h.databaseError(w, "get server for protocol topology validation", err)
			return
		}
		if realityServerNameChanged && realityServerNameIsNode(server, *request.RealityServerName) {
			writeInvalidRequest(w, realityServerNameIsNodeMessage)
			return
		}
		role := platform.EffectiveDeploymentRole(server.DeploymentRole)
		if request.Protocol != nil && !platform.ProtocolSupportsDeploymentRole(*request.Protocol, role) {
			writeInvalidRequest(w, "The selected protocol is not supported on this node deployment role.")
			return
		}

		effectiveProtocol := ""
		if request.Protocol != nil {
			effectiveProtocol = *request.Protocol
		}
		effectiveDomain := ""
		if request.Hysteria2Domain != nil {
			effectiveDomain = *request.Hysteria2Domain
		}
		if effectiveProtocol == "" || (effectiveProtocol == platform.VPNProtocolHysteria2 && request.Hysteria2Domain == nil) {
			current, err := repository.GetProtocolSettings(r.Context(), serverID)
			if errors.Is(err, pgx.ErrNoRows) {
				writeServerNotFound(w)
				return
			}
			if err != nil {
				h.databaseError(w, "get current protocol settings for topology validation", err)
				return
			}
			if effectiveProtocol == "" {
				effectiveProtocol = current.Protocol
			}
			if request.Hysteria2Domain == nil {
				effectiveDomain = current.Hysteria2Domain
			}
		}

		if role == platform.DeploymentRoleHybrid {
			if effectiveProtocol == platform.VPNProtocolHysteria2 && strings.TrimSpace(effectiveDomain) == "" {
				writeInvalidRequest(w, "Hysteria2 on a Hybrid Node requires a dedicated DNS hostname for its independent certificate.")
				return
			}
			managerHostname := strings.TrimSpace(server.Hostname)
			if managerHostname == "" && validHysteria2ServerName(server.Name) {
				managerHostname = strings.TrimSpace(server.Name)
			}
			if strings.TrimSpace(effectiveDomain) != "" && managerHostname != "" && strings.EqualFold(strings.TrimSpace(effectiveDomain), managerHostname) {
				writeInvalidRequest(w, "Hysteria2 on a Hybrid Node must use a DNS hostname different from the Manager hostname.")
				return
			}
		}
	}

	settings, err := repository.UpdateProtocolSettings(r.Context(), serverID, input)
	if errors.Is(err, pgx.ErrNoRows) {
		writeServerNotFound(w)
		return
	}
	if err != nil {
		h.databaseError(w, "update protocol settings", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, newProtocolSettingsResponse(settings))
}

func (h *Handler) ConfigureRecommendedProtocolSettings(w http.ResponseWriter, r *http.Request) {
	repository, ok := h.protocolSettingsRepository()
	if !ok {
		h.databaseError(w, "get protocol settings repository", errors.New("protocol settings repository is unavailable"))
		return
	}

	serverID := r.PathValue("server_id")
	server, err := h.servers.GetServerByID(r.Context(), serverID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeServerNotFound(w)
		return
	}
	if err != nil {
		h.databaseError(w, "get server for recommended protocol settings", err)
		return
	}

	var request struct {
		ServerName string `json:"serverName"`
	}
	if r.Body == nil {
		writeInvalidRequest(w, "Provide a Reality handshake server name in the request body.")
		return
	}
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		writeInvalidRequest(w, "Provide a Reality handshake server name in the request body.")
		return
	}
	serverName := strings.ToLower(strings.TrimSpace(request.ServerName))
	if !validHysteria2ServerName(serverName) || isIPAddress(serverName) {
		writeInvalidRequest(w, "Reality handshake server name must be a valid DNS hostname.")
		return
	}
	if realityServerNameIsNode(server, serverName) {
		writeInvalidRequest(w, realityServerNameIsNodeMessage)
		return
	}

	keypair, err := h.generateRealityKeypair()
	if err != nil {
		h.logger.Error("generate Reality keypair failed", "server_id", serverID, "error", err)
		httpx.WriteJSON(w, http.StatusInternalServerError, httpx.Error("keypair_generation_failed", "Failed to generate Reality keypair."))
		return
	}

	shortID, err := generateRealityShortID()
	if err != nil {
		h.logger.Error("generate Reality short ID failed", "server_id", serverID, "error", err)
		httpx.WriteJSON(w, http.StatusInternalServerError, httpx.Error("short_id_generation_failed", "Failed to generate Reality short ID."))
		return
	}

	settings, err := repository.ConfigureRecommendedReality(r.Context(), serverID, RecommendedRealityInput{
		PrivateKey: keypair.PrivateKey,
		PublicKey:  keypair.PublicKey,
		ShortID:    shortID,
		ServerName: serverName,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeServerNotFound(w)
		return
	}
	if err != nil {
		h.databaseError(w, "store recommended Reality settings", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, newProtocolSettingsResponse(settings))
}

const realityServerNameIsNodeMessage = "Use an external TLS site for Reality, not this VPN node's hostname."

// realityServerNameIsNode reports whether a Reality handshake name points back
// at the node itself. Reality must borrow another site's TLS handshake; the
// node hostname usually has no TLS 1.3 site behind it (or no DNS record).
func realityServerNameIsNode(server Server, name string) bool {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	return strings.EqualFold(name, strings.TrimSuffix(strings.TrimSpace(server.Hostname), ".")) ||
		strings.EqualFold(name, strings.TrimSuffix(strings.TrimSpace(server.Name), "."))
}

func isIPAddress(value string) bool {
	_, err := netip.ParseAddr(value)
	return err == nil
}

func (h *Handler) GenerateRealityKeypair(w http.ResponseWriter, r *http.Request) {
	repository, ok := h.protocolSettingsRepository()
	if !ok {
		h.databaseError(w, "get protocol settings repository", errors.New("protocol settings repository is unavailable"))
		return
	}

	keypair, err := h.generateRealityKeypair()
	if err != nil {
		h.logger.Error("generate Reality keypair failed", "server_id", r.PathValue("server_id"), "error", err)
		httpx.WriteJSON(w, http.StatusInternalServerError, httpx.Error("keypair_generation_failed", "Failed to generate Reality keypair."))
		return
	}

	settings, err := repository.UpdateRealityKeypair(r.Context(), r.PathValue("server_id"), UpdateRealityKeypairInput{
		PrivateKey: keypair.PrivateKey,
		PublicKey:  keypair.PublicKey,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeServerNotFound(w)
		return
	}
	if err != nil {
		h.databaseError(w, "update Reality keypair", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, newProtocolSettingsResponse(settings))
}

func (h *Handler) ConfigureRecommendedWireGuard(w http.ResponseWriter, r *http.Request) {
	repository, ok := h.protocolSettingsRepository()
	if !ok {
		h.databaseError(w, "get protocol settings repository", errors.New("protocol settings repository is unavailable"))
		return
	}

	keypair, err := wgcredentials.GenerateKeypair()
	if err != nil {
		h.logger.Error("generate WireGuard keypair failed", "server_id", r.PathValue("server_id"), "error", err)
		httpx.WriteJSON(w, http.StatusInternalServerError, httpx.Error("keypair_generation_failed", "Failed to generate WireGuard keypair."))
		return
	}

	settings, err := repository.ConfigureRecommendedWireGuard(r.Context(), r.PathValue("server_id"), UpdateWireGuardKeypairInput{
		PrivateKey: keypair.PrivateKey,
		PublicKey:  keypair.PublicKey,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeServerNotFound(w)
		return
	}
	if err != nil {
		h.databaseError(w, "configure recommended WireGuard settings", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, newProtocolSettingsResponse(settings))
}

func (h *Handler) protocolSettingsRepository() (protocolSettingsRepository, bool) {
	repository, ok := h.servers.(protocolSettingsRepository)
	return repository, ok
}

func validateProtocolSettingsInput(input UpdateProtocolSettingsInput) error {
	if input.Protocol != nil && *input.Protocol != "vless" && *input.Protocol != "wireguard" && *input.Protocol != "hysteria2" && *input.Protocol != "shadowsocks" && *input.Protocol != "mtproto" {
		return errors.New("protocol must be one of: vless, wireguard, hysteria2, shadowsocks, mtproto")
	}
	if input.VLESSPort != nil && (*input.VLESSPort < 1 || *input.VLESSPort > 65535) {
		return errors.New("vlessPort must be between 1 and 65535")
	}
	if input.VLESSNetwork != nil && !validVLESSNetwork(*input.VLESSNetwork) {
		return errors.New("vlessNetwork must be tcp: the managed VLESS / Reality inbound serves raw TCP only")
	}
	if input.VLESSFlow != nil && !validVLESSFlow(*input.VLESSFlow) {
		return errors.New("vlessFlow must be empty or xtls-rprx-vision")
	}
	if input.RealityServerName != nil && *input.RealityServerName != "" &&
		(!validHysteria2ServerName(strings.ToLower(*input.RealityServerName)) || isIPAddress(*input.RealityServerName)) {
		return errors.New("realityServerName must be a DNS hostname")
	}
	if input.WireGuardPort != nil && (*input.WireGuardPort < 1 || *input.WireGuardPort > 65535) {
		return errors.New("wireGuardPort must be between 1 and 65535")
	}
	if input.WireGuardAddress != nil {
		prefix, err := netip.ParsePrefix(*input.WireGuardAddress)
		if err != nil || !prefix.Addr().Is4() || prefix.Bits() > 30 {
			return errors.New("wireGuardAddress must be an IPv4 prefix with room for peers")
		}
	}
	if input.WireGuardDNS != nil {
		address, err := netip.ParseAddr(*input.WireGuardDNS)
		if err != nil || !address.IsValid() {
			return errors.New("wireGuardDns must be an IP address")
		}
	}
	if input.Hysteria2Port != nil && (*input.Hysteria2Port < 1 || *input.Hysteria2Port > 65535) {
		return errors.New("hysteria2Port must be between 1 and 65535")
	}
	if input.Hysteria2Domain != nil && !validHysteria2ServerName(*input.Hysteria2Domain) {
		return errors.New("hysteria2Domain must be a valid DNS hostname")
	}
	if input.Hysteria2ACMEEmail != nil && !validHysteria2Email(*input.Hysteria2ACMEEmail) {
		return errors.New("hysteria2AcmeEmail must be a valid email address")
	}
	if input.Hysteria2MasqueradeURL != nil && !validHysteria2MasqueradeURL(*input.Hysteria2MasqueradeURL) {
		return errors.New("hysteria2MasqueradeUrl must match the fixed RouteGate masquerade target")
	}
	if input.ShadowsocksPort != nil && (*input.ShadowsocksPort < 1 || *input.ShadowsocksPort > 65535) {
		return errors.New("shadowsocksPort must be between 1 and 65535")
	}
	if input.MTProtoPort != nil && (*input.MTProtoPort < 1 || *input.MTProtoPort > 65535) {
		return errors.New("mtprotoPort must be between 1 and 65535")
	}
	return nil
}

// validVLESSNetwork accepts only transports the node runtime serves. The
// rendered sing-box VLESS inbound sets no transport, so any other value would
// either be rejected by the database or hand clients a link the node cannot
// accept.
func validVLESSNetwork(network string) bool {
	switch strings.ToLower(network) {
	case "", "tcp":
		return true
	default:
		return false
	}
}

func validVLESSFlow(flow string) bool {
	switch flow {
	case "", "xtls-rprx-vision":
		return true
	default:
		return false
	}
}

func generateRealityShortID() (string, error) {
	value := make([]byte, realityShortIDBytes)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func validHysteria2ServerName(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	labels := strings.Split(value, ".")
	if len(value) < 4 || len(value) > 253 || len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if !((char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char == '-') {
				return false
			}
		}
	}
	return true
}

func validHysteria2Email(value string) bool {
	value = strings.TrimSpace(value)
	address, err := mail.ParseAddress(value)
	return err == nil && address.Address == value
}

func validHysteria2MasqueradeURL(value string) bool {
	parsed, err := url.Parse(strings.TrimSpace(value))
	return err == nil && parsed.String() == "https://www.cloudflare.com/" && parsed.User == nil && parsed.Fragment == ""
}
