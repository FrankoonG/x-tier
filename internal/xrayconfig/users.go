package xrayconfig

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/xraynative"
)

// BuildManagedInbound derives a private account list without mutating Config.
// Returned principals are exactly those emitted by the pinned protocol. Quota,
// rate/session limits and kicks belong to the daemon's admission/usage ledger.
// A caller must skip the returned inbound when Enabled is false: an empty HTTP
// account map is anonymous, and empty SS2022 users select its single-user mode.
func BuildManagedInbound(cfg configstore.Config, in configstore.InboundConfig, now time.Time) (configstore.InboundConfig, map[string]string, error) {
	if now.IsZero() || now.Unix() < 0 {
		return configstore.InboundConfig{}, nil, errors.New("xrayconfig: invalid managed-user clock")
	}
	if in.Native != nil {
		native := *in.Native
		native.Settings = slices.Clone(native.Settings)
		native.StreamSettings = slices.Clone(native.StreamSettings)
		native.Sniffing = slices.Clone(native.Sniffing)
		in.Native = &native
	}
	principals := map[string]string{}
	if !in.ManagedUsers {
		return in, principals, nil
	}
	if err := configstore.ValidateUsers(cfg); err != nil {
		return configstore.InboundConfig{}, nil, err
	}
	if err := configstore.ValidateManagedInbound(in); err != nil {
		return configstore.InboundConfig{}, nil, err
	}
	protocol, err := configstore.ManagedInboundProtocol(in)
	if err != nil {
		return configstore.InboundConfig{}, nil, err
	}
	raw := in.Native.Settings
	if len(raw) == 0 {
		raw = json.RawMessage(`{}`)
	}
	var settings map[string]json.RawMessage
	if json.Unmarshal(raw, &settings) != nil {
		return configstore.InboundConfig{}, nil, errors.New("xrayconfig: invalid managed inbound settings")
	}
	managed, err := managedAccounts(cfg, in, protocol, now)
	if err != nil {
		return configstore.InboundConfig{}, nil, err
	}
	accounts := []json.RawMessage{}
	for _, account := range managed {
		principals[account.principal] = account.userID
		accounts = append(accounts, account.entry)
	}
	if len(accounts) == 0 {
		in.Enabled = false
		in.DisabledCause = configstore.ManagedUsersEmptyInboundCause
		return in, principals, nil
	}
	field := "clients"
	if protocol == "socks" || protocol == "mixed" || protocol == "http" {
		field = "accounts"
	}
	if protocol == "hysteria" {
		field = "users"
	}
	settings[field], err = json.Marshal(accounts)
	if err != nil {
		return configstore.InboundConfig{}, nil, errors.New("xrayconfig: managed-user account encoding failed")
	}
	if protocol == "socks" || protocol == "mixed" {
		settings["auth"] = json.RawMessage(`"password"`)
	}
	in.Native.Settings, err = json.Marshal(settings)
	if err != nil {
		return configstore.InboundConfig{}, nil, errors.New("xrayconfig: managed-user settings encoding failed")
	}
	if err := xraynative.Validate(configstore.EffectiveInboundProtocol(in), in.Listen, in.Native.Settings, in.Native.StreamSettings, in.Native.Sniffing); err != nil {
		return configstore.InboundConfig{}, nil, err
	}
	return in, principals, nil
}

// managedAccount is one managed user's account on one inbound: its Xray
// entry, principal (the Xray email), user ID, and the credential the
// compiler checks node accounts against. It is never logged.
type managedAccount struct {
	entry             json.RawMessage
	principal, userID string
	secret            string
}

// managedAccounts lists the accounts of the users assigned to in that are
// eligible for protocol at now, ordered by user ID. Two users with the same
// principal are refused rather than letting Xray pick one.
func managedAccounts(cfg configstore.Config, in configstore.InboundConfig, protocol string, now time.Time) ([]managedAccount, error) {
	ids := make([]string, 0, len(cfg.Users))
	for id := range cfg.Users {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	seen := map[string]bool{}
	var accounts []managedAccount
	for _, id := range ids {
		u := cfg.Users[id]
		if !slices.Contains(u.InboundIDs, configstore.EffectiveInboundID(in)) || !configstore.UserEligible(u, protocol, now) {
			continue
		}
		entry, principal, err := configstore.ManagedUserAccount(u, protocol)
		if err != nil {
			return nil, err
		}
		if seen[principal] {
			return nil, errors.New("xrayconfig: ambiguous managed-user principal")
		}
		seen[principal] = true
		accounts = append(accounts, managedAccount{entry: entry, principal: principal, userID: id, secret: u.Credentials[protocol].Secret})
	}
	return accounts, nil
}
