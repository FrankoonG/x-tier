// Package remotecontrol provides one bounded CLI request over operator-configured
// SSH. Its authority is the SSH operating-system account, never a book Admin
// grant, discovered peer, or claim inferred from an endpoint address.
package remotecontrol

import (
	"errors"
	"net/netip"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const ProfileVersion uint32 = 1
const MaxProfiles = 64

var ErrProfile = errors.New("remotecontrol: invalid operator SSH profile")
var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
var userPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`)
var allowedScopes = map[string]bool{"node.read": true, "node.write": true, "user.read": true, "user.write": true, "policy.read": true, "policy.write": true, "book.read": true, "book.write": true, "cert.read": true, "cert.write": true}

type Profile struct {
	Version          uint32   `json:"version"`
	Name             string   `json:"name"`
	Host             string   `json:"host"`
	Port             uint16   `json:"port"`
	User             string   `json:"user"`
	IdentityFile     string   `json:"identity_file"`
	KnownHostsFile   string   `json:"known_hosts_file"`
	RemoteConfigPath string   `json:"remote_config_path"`
	RemoteBinary     string   `json:"remote_binary"`
	Allow            []string `json:"allow"`
}

func (Profile) String() string   { return "[operator SSH profile; paths redacted]" }
func (Profile) GoString() string { return "remotecontrol.Profile{[paths redacted]}" }

type PublicProfile struct {
	Name               string   `json:"name"`
	Host               string   `json:"host"`
	Port               uint16   `json:"port"`
	User               string   `json:"user"`
	Allow              []string `json:"allow"`
	Transport          string   `json:"transport"`
	Authority          string   `json:"authority"`
	IdentityConfigured bool     `json:"identity_configured"`
	HostKeysConfigured bool     `json:"hostkeys_configured"`
	ConfigConfigured   bool     `json:"config_configured"`
}

func (p Profile) Public() PublicProfile {
	return PublicProfile{Name: p.Name, Host: p.Host, Port: p.Port, User: p.User, Allow: append([]string(nil), p.Allow...), Transport: "ssh_stdio", Authority: "ssh_os_account", IdentityConfigured: p.IdentityFile != "", HostKeysConfigured: p.KnownHostsFile != "", ConfigConfigured: p.RemoteConfigPath != ""}
}
func validText(s string, max int) bool {
	if s == "" || len(s) > max || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func ValidateScopes(scopes []string) error {
	if len(scopes) == 0 || len(scopes) > len(allowedScopes) {
		return ErrProfile
	}
	seen := map[string]bool{}
	for _, scope := range scopes {
		if !allowedScopes[scope] || seen[scope] {
			return ErrProfile
		}
		seen[scope] = true
	}
	return nil
}
func ValidateProfile(p Profile) error {
	if p.Version != ProfileVersion || !tokenPattern.MatchString(p.Name) || p.Port == 0 || !userPattern.MatchString(p.User) || !validText(p.Host, 253) || ValidateScopes(p.Allow) != nil {
		return ErrProfile
	}
	if ip, err := netip.ParseAddr(p.Host); err == nil {
		if ip.Zone() != "" || ip.Is4In6() || ip.IsUnspecified() || ip.IsMulticast() || ip.String() != p.Host {
			return ErrProfile
		}
	} else {
		if p.Host != strings.ToLower(p.Host) {
			return ErrProfile
		}
		for _, label := range strings.Split(p.Host, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return ErrProfile
			}
			for _, c := range label {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					return ErrProfile
				}
			}
		}
	}
	for _, file := range []string{p.IdentityFile, p.KnownHostsFile} {
		if !validText(file, 4096) || !filepath.IsAbs(file) || filepath.Clean(file) != file || strings.ContainsAny(file, "%\"\x00") {
			return ErrProfile
		}
	}
	if !validText(p.RemoteConfigPath, 4096) || !path.IsAbs(p.RemoteConfigPath) || path.Clean(p.RemoteConfigPath) != p.RemoteConfigPath || strings.ContainsRune(p.RemoteConfigPath, '\\') {
		return ErrProfile
	}
	if p.RemoteBinary != "xtierctl" && (!validText(p.RemoteBinary, 4096) || !path.IsAbs(p.RemoteBinary) || path.Clean(p.RemoteBinary) != p.RemoteBinary || strings.ContainsRune(p.RemoteBinary, '\\')) {
		return ErrProfile
	}
	return nil
}
func ValidateProfiles(profiles map[string]Profile) error {
	if len(profiles) > MaxProfiles {
		return ErrProfile
	}
	for name, p := range profiles {
		if name != p.Name || ValidateProfile(p) != nil {
			return ErrProfile
		}
	}
	return nil
}
func normalizedScopes(scopes []string) []string {
	result := append([]string(nil), scopes...)
	sort.Strings(result)
	return result
}

func posixQuote(value string) (string, error) {
	if !validText(value, 4096) {
		return "", ErrProfile
	}
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'", nil
}
func remoteCommand(p Profile) (string, error) {
	args := []string{p.RemoteBinary, "control", "stdio", "--config", p.RemoteConfigPath, "--scope", strings.Join(normalizedScopes(p.Allow), ",")}
	quoted := make([]string, len(args))
	for i, arg := range args {
		value, err := posixQuote(arg)
		if err != nil {
			return "", err
		}
		quoted[i] = value
	}
	return strings.Join(quoted, " "), nil
}
