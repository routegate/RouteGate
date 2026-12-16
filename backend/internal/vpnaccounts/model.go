package vpnaccounts

import "time"

const (
	StatusCreated   = "created"
	StatusActive    = "active"
	StatusSuspended = "suspended"
	StatusExpired   = "expired"
	StatusRevoked   = "revoked"
)

const (
	SubscriptionTokenStatusActive  = "active"
	SubscriptionTokenStatusRevoked = "revoked"
)

const (
	RoutingActionDirect = "direct"
	RoutingActionVPN    = "vpn"
	RoutingActionBlock  = "block"
)

type Account struct {
	ID                  string     `json:"id"`
	DisplayName         string     `json:"displayName"`
	Email               string     `json:"email,omitempty"`
	Phone               string     `json:"phone,omitempty"`
	TelegramUsername    string     `json:"telegramUsername,omitempty"`
	TelegramRecipientID string     `json:"telegramRecipientId,omitempty"`
	Status              string     `json:"status"`
	ExpiresAt           *time.Time `json:"expiresAt,omitempty"`
	MaxDevices          *int       `json:"maxDevices,omitempty"`
	ServerID            string     `json:"serverId,omitempty"`
	VLESSUUID           string     `json:"vlessUuid,omitempty"`
	CreatedAt           time.Time  `json:"createdAt"`
	UpdatedAt           time.Time  `json:"updatedAt"`
	ConfigUpdatedAt     time.Time  `json:"configUpdatedAt"`
}

type SubscriptionToken struct {
	ID           string     `json:"id"`
	VPNAccountID string     `json:"vpnAccountId"`
	DeviceID     string     `json:"deviceId,omitempty"`
	TokenHash    string     `json:"-"`
	Status       string     `json:"status"`
	ExpiresAt    *time.Time `json:"expiresAt,omitempty"`
	LastUsedAt   *time.Time `json:"lastUsedAt,omitempty"`
	RevokedAt    *time.Time `json:"revokedAt,omitempty"`
	CreatedAt    time.Time  `json:"createdAt"`
	UpdatedAt    time.Time  `json:"updatedAt"`
}

type SubscriptionProfile struct {
	Account        Account
	Server         *SubscriptionServer
	Credentials    SubscriptionCredentials
	RoutingProfile *RoutingProfile
	// savedServer holds the node's saved (possibly unapplied) settings. It is
	// used to validate profile edits and, only by an explicit permission-gated
	// preliminary-import request, to render clearly labelled unapplied VLESS
	// client material. Normal subscriptions always use applied settings.
	savedServer *SubscriptionServer
}

type SubscriptionCredentials struct {
	VLESS       VLESSCredentials
	Reality     RealityCredentials
	WireGuard   WireGuardCredentials
	Hysteria2   Hysteria2Credentials
	Shadowsocks ShadowsocksCredentials
}

type VLESSCredentials struct {
	UUID    string
	Flow    string
	Network string
}

type RealityCredentials struct {
	PublicKey  string
	ShortID    string
	ServerName string
}

type WireGuardCredentials struct {
	PrivateKey string
	PublicKey  string
	Address    string
}

type Hysteria2Credentials struct {
	Username string
	Password string
}

type ShadowsocksCredentials struct {
	Username string
	UserKey  string
}

type SubscriptionServer struct {
	ClientHostname        string
	ID                    string
	Name                  string
	Hostname              string
	PublicIP              string
	Location              string
	Provider              string
	VLESSPort             int
	VLESSFlow             string
	VLESSNetwork          string
	RealityPublicKey      string
	RealityShortID        string
	RealityServerName     string
	VPNProtocol           string
	WireGuardPort         int
	WireGuardAddress      string
	WireGuardDNS          string
	WireGuardPublicKey    string
	Hysteria2Port         int
	Hysteria2Domain       string
	Hysteria2ACMEEmail    string
	ShadowsocksPort       int
	ShadowsocksMethod     string
	ShadowsocksServerKey  string
	MTProtoPort           int
	MTProtoSecret         string
	MTProtoFrontingDomain string
	// AwaitingFirstApply is true while the node has no Agent-confirmed config
	// apply. Its saved settings are not running yet, so no client material is
	// served for it.
	AwaitingFirstApply bool
	// deployment is what the node's active config version deploys for the
	// account this view was loaded for; nil when no snapshot is available.
	deployment *accountDeployment
}

type RoutingProfile struct {
	ID          string               `json:"id"`
	Name        string               `json:"name"`
	Description string               `json:"description,omitempty"`
	IsDefault   bool                 `json:"isDefault"`
	Rules       []RoutingProfileRule `json:"rules"`
}

type RoutingProfileRule struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Priority       int      `json:"priority"`
	Action         string   `json:"action"`
	Domains        []string `json:"domains,omitempty"`
	DomainSuffixes []string `json:"domainSuffixes,omitempty"`
	DomainKeywords []string `json:"domainKeywords,omitempty"`
	IPCIDRs        []string `json:"ipCidrs,omitempty"`
	GeoSites       []string `json:"geoSites,omitempty"`
	GeoIPs         []string `json:"geoIps,omitempty"`
}

type CreateAccountInput struct {
	DisplayName      string
	Email            string
	Phone            string
	TelegramUsername string
	Status           string
	ExpiresAt        *time.Time
	MaxDevices       *int
	ServerID         string
}

type UpdateAccountInput struct {
	DisplayName         *string
	Email               *string
	Phone               *string
	TelegramUsername    *string
	TelegramRecipientID *string
	Status              *string
	ExpiresAt           *time.Time
	ClearExpiresAt      bool
	MaxDevices          *int
	ClearMaxDevices     bool
	ServerID            *string
}

type CreateSubscriptionTokenInput struct {
	VPNAccountID string
	TokenHash    string
	ExpiresAt    *time.Time
}

type AccountFilter struct {
	Status     string
	ServerID   string
	Search     string
	SearchUUID string
	Limit      int
	Offset     int
}

func ValidStatus(status string) bool {
	switch status {
	case StatusCreated, StatusActive, StatusSuspended, StatusExpired, StatusRevoked:
		return true
	default:
		return false
	}
}
