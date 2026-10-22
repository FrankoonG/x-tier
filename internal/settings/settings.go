package settings

import (
	"fmt"
	"strings"
)

type codedSettingsError struct {
	code string
	err  error
}

func (e codedSettingsError) Error() string           { return e.err.Error() }
func (e codedSettingsError) Unwrap() error           { return e.err }
func (e codedSettingsError) PublicErrorCode() string { return e.code }

func settingsErrorf(format string, args ...any) error {
	code, _, _ := strings.Cut(format, ":")
	if !strings.HasPrefix(code, "settings.") {
		panic("settings: invalid coded error format")
	}
	return codedSettingsError{code: code, err: fmt.Errorf(format, args...)}
}

const (
	DefaultLogLevel         = "info"
	DefaultMaxPathHops      = 5
	DefaultMaxResponseNodes = 1024
	DefaultMaxResponseBytes = 1048576
	DefaultMaxCacheEntries  = 5000
	DefaultMaxFetchFanOut   = 8

	HardMaxPathHops      = 10
	HardMaxResponseNodes = 65536
	HardMaxResponseBytes = 16 << 20
	HardMaxCacheEntries  = 100000
	HardMaxFetchFanOut   = 64
)

// Config holds node-local system settings. MaxPathHops is the single limit
// on the number of hops of a route path.
type Config struct {
	DataDir          string `json:"data_dir,omitempty"`
	LogLevel         string `json:"log_level,omitempty"`
	MaxPathHops      int    `json:"max_path_hops,omitempty"`
	MaxResponseNodes int    `json:"max_response_nodes,omitempty"`
	MaxResponseBytes int    `json:"max_response_bytes,omitempty"`
	MaxCacheEntries  int    `json:"max_cache_entries,omitempty"`
	MaxFetchFanOut   int    `json:"max_fetch_fan_out,omitempty"`
}

func Defaults() Config {
	return Config{
		LogLevel:         DefaultLogLevel,
		MaxPathHops:      DefaultMaxPathHops,
		MaxResponseNodes: DefaultMaxResponseNodes,
		MaxResponseBytes: DefaultMaxResponseBytes,
		MaxCacheEntries:  DefaultMaxCacheEntries,
		MaxFetchFanOut:   DefaultMaxFetchFanOut,
	}
}

func ApplyDefaults(c Config) Config {
	d := Defaults()
	if c.DataDir != "" {
		d.DataDir = c.DataDir
	}
	if c.LogLevel != "" {
		d.LogLevel = c.LogLevel
	}
	if c.MaxPathHops != 0 {
		d.MaxPathHops = c.MaxPathHops
	}
	if c.MaxResponseNodes != 0 {
		d.MaxResponseNodes = c.MaxResponseNodes
	}
	if c.MaxResponseBytes != 0 {
		d.MaxResponseBytes = c.MaxResponseBytes
	}
	if c.MaxCacheEntries != 0 {
		d.MaxCacheEntries = c.MaxCacheEntries
	}
	if c.MaxFetchFanOut != 0 {
		d.MaxFetchFanOut = c.MaxFetchFanOut
	}
	return d
}

func Validate(c Config) error {
	c = ApplyDefaults(c)
	if c.LogLevel != "debug" && c.LogLevel != "info" && c.LogLevel != "warn" && c.LogLevel != "error" {
		return settingsErrorf("settings.invalid_log_level: %s", c.LogLevel)
	}
	if c.MaxPathHops < 1 || c.MaxPathHops > HardMaxPathHops {
		return settingsErrorf("settings.max_path_hops_out_of_range: %d", c.MaxPathHops)
	}
	if c.MaxResponseNodes < 1 || c.MaxResponseNodes > HardMaxResponseNodes {
		return settingsErrorf("settings.max_response_nodes_out_of_range: %d", c.MaxResponseNodes)
	}
	if c.MaxResponseBytes < 1 || c.MaxResponseBytes > HardMaxResponseBytes {
		return settingsErrorf("settings.max_response_bytes_out_of_range: %d", c.MaxResponseBytes)
	}
	if c.MaxCacheEntries < 1 || c.MaxCacheEntries > HardMaxCacheEntries {
		return settingsErrorf("settings.max_cache_entries_out_of_range: %d", c.MaxCacheEntries)
	}
	if c.MaxFetchFanOut < 1 || c.MaxFetchFanOut > HardMaxFetchFanOut {
		return settingsErrorf("settings.max_fetch_fan_out_out_of_range: %d", c.MaxFetchFanOut)
	}
	return nil
}
