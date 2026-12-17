package buildinfo

import "regexp"

var releaseVersion = regexp.MustCompile(`^v[0-9]+[.][0-9]+[.][0-9]+(-rc[.][0-9]+)?$`)

const (
	AgentProtocolVersion                 = 1
	MinimumSupportedAgentProtocolVersion = 1
	RecommendedAgentVersion              = "dev"
	ExpectedDatabaseSchemaVersion        = 171
	WebUIVersion                         = "dev"
	UpdateStatus                         = "manual"
	UpdateChannel                        = "development"
)

var (
	Version              = "dev"
	GitCommit            = "unknown"
	BuildDate            = "unknown"
	AgentInstallerSHA256 = "unknown"
	AgentBundleBaseURL   = ""
)

type Info struct {
	Version                       string
	GitCommit                     string
	BuildDate                     string
	AgentInstallerSHA256          string
	AgentBundleBaseURL            string
	AgentProtocolVersion          int
	MinimumAgentProtocolVersion   int
	RecommendedAgentVersion       string
	ExpectedDatabaseSchemaVersion int
	WebUIVersion                  string
	UpdateStatus                  string
	UpdateChannel                 string
	AutomaticUpdatesSupported     bool
}

func Current() Info {
	ui, channel, agent := WebUIVersion, UpdateChannel, RecommendedAgentVersion
	if match := releaseVersion.FindStringSubmatch(Version); match != nil {
		ui, channel, agent = Version, "stable", Version
		if match[1] != "" {
			channel = "rc"
		}
	}
	return Info{
		Version:                       valueOrDefault(Version, "dev"),
		GitCommit:                     valueOrDefault(GitCommit, "unknown"),
		BuildDate:                     valueOrDefault(BuildDate, "unknown"),
		AgentInstallerSHA256:          valueOrDefault(AgentInstallerSHA256, "unknown"),
		AgentBundleBaseURL:            AgentBundleBaseURL,
		AgentProtocolVersion:          AgentProtocolVersion,
		MinimumAgentProtocolVersion:   MinimumSupportedAgentProtocolVersion,
		RecommendedAgentVersion:       agent,
		ExpectedDatabaseSchemaVersion: ExpectedDatabaseSchemaVersion,
		WebUIVersion:                  ui,
		UpdateStatus:                  UpdateStatus,
		UpdateChannel:                 channel,
		AutomaticUpdatesSupported:     false,
	}
}

func valueOrDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
