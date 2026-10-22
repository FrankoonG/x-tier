package configstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"sort"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/settings"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// Schema 3 keeps only node-local settings. Everything that configured the
// manual node interconnect (peers, their profiles and trust, node-security
// bindings, per-source egress grants, pasted forwarding intents, the
// credential quarantine ledger, peak routes) is dropped explicitly, and the
// migration reports what it dropped instead of failing (decision D2).

// MigrationReport lists what one schema migration dropped or changed. Items
// name configuration entries only by their non-secret identifiers.
type MigrationReport struct {
	FromSchemaVersion int             `json:"from_schema_version"`
	ToSchemaVersion   int             `json:"to_schema_version"`
	Items             []MigrationItem `json:"items"`
}

// MigrationItem is one kind of change with the entries it affected.
type MigrationItem struct {
	Code    string   `json:"code"`
	Message string   `json:"message"`
	Count   int      `json:"count"`
	IDs     []string `json:"ids,omitempty"`
}

const (
	MigrationPeersDropped             = "config.migration.peers_dropped"
	MigrationXrayProfilesDropped      = "config.migration.xray_profiles_dropped"
	MigrationCarrierProfilesDropped   = "config.migration.carrier_profiles_dropped"
	MigrationPeerTrustDropped         = "config.migration.peer_trust_dropped"
	MigrationNodeEgressGrantsDropped  = "config.migration.node_egress_grants_dropped"
	MigrationNodeSecurityDropped      = "config.migration.node_security_dropped"
	MigrationForwardingDropped        = "config.migration.forwarding_dropped"
	MigrationCredentialLedgerDropped  = "config.migration.peer_credential_quarantines_dropped"
	MigrationNodeRoleDropped          = "config.migration.node_role_dropped"
	MigrationInboundSOCKSConverted    = "config.migration.inbound_socks_converted"
	MigrationInboundCarrierMoved      = "config.migration.inbound_carrier_profile_moved"
	MigrationInboundExitPeerRemoved   = "config.migration.inbound_exit_peer_removed"
	MigrationInboundDropped           = "config.migration.inbound_dropped"
	MigrationRoutePeakDropped         = "config.migration.route_peak_dropped"
	MigrationRouteInvalidDropped      = "config.migration.route_invalid_dropped"
	MigrationRoutePathsReduced        = "config.migration.route_paths_reduced"
	MigrationInboundRouteUnbound      = "config.migration.inbound_route_unbound"
	MigrationUserRouteDisabled        = "config.migration.user_route_disabled"
	MigrationRuleRouteBlocked         = "config.migration.rule_route_blocked"
	MigrationRuleIngressDisabled      = "config.migration.rule_ingress_disabled"
	MigrationExitPeerRemovedCause     = "disabled during migration: its exit peer was removed; bind a route before enabling"
	MigrationInboundRouteDroppedCause = "disabled during migration: its route was dropped; bind a route before enabling"
)

var migrationMessages = map[string]string{
	MigrationPeersDropped:            "manual peers were dropped; nodes now connect through realms",
	MigrationXrayProfilesDropped:     "Xray node-link profiles were dropped",
	MigrationCarrierProfilesDropped:  "carrier profiles were dropped; protocol settings live on inbounds",
	MigrationPeerTrustDropped:        "peer trust grants were dropped",
	MigrationNodeEgressGrantsDropped: "per-source node egress grants were dropped",
	MigrationNodeSecurityDropped:     "node-security bindings were dropped",
	MigrationForwardingDropped:       "pasted forwarding intents were dropped; port mapping is automatic",
	MigrationCredentialLedgerDropped: "peer credential quarantine records were dropped",
	MigrationNodeRoleDropped:         "the node role was dropped",
	MigrationInboundSOCKSConverted:   "the user SOCKS listener now carries its own credentials",
	MigrationInboundCarrierMoved:     "carrier profile protocol settings were moved onto inbounds",
	MigrationInboundExitPeerRemoved:  "inbounds that exited through a peer were disabled",
	MigrationInboundDropped:          "inbounds that could not be expressed in schema 3 were dropped",
	MigrationRoutePeakDropped:        "routes with the peak strategy were dropped",
	MigrationRouteInvalidDropped:     "routes that could not be reduced to node sequences were dropped",
	MigrationRoutePathsReduced:       "route paths now name nodes only; inbounds and addresses are derived",
	MigrationInboundRouteUnbound:     "inbounds bound to a dropped route were unbound and disabled",
	MigrationUserRouteDisabled:       "users whose default route was dropped were disabled",
	MigrationRuleRouteBlocked:        "rules that routed to a dropped route now block",
	MigrationRuleIngressDisabled:     "rules whose only listeners were dropped were disabled",
}

func (r *MigrationReport) add(code string, ids []string, count int) {
	if count <= 0 {
		return
	}
	ids = slices.Clone(ids)
	sort.Strings(ids)
	r.Items = append(r.Items, MigrationItem{Code: code, Message: migrationMessages[code], Count: count, IDs: ids})
}

func (r *MigrationReport) addIDs(code string, ids []string) {
	r.add(code, ids, len(ids))
}

// Empty reports whether the migration dropped or changed nothing.
func (r MigrationReport) Empty() bool { return len(r.Items) == 0 }

// MigrationReportFor recomputes the report of migrating one historical
// document, such as the retained pre-migration copy. A current-schema
// document has no report.
func MigrationReportFor(payload []byte) (MigrationReport, error) {
	schemaVersion, versioned, err := configSchemaFromJSON(payload)
	if err != nil {
		return MigrationReport{}, err
	}
	if versioned && schemaVersion >= CurrentSchemaVersion {
		return MigrationReport{FromSchemaVersion: schemaVersion, ToSchemaVersion: CurrentSchemaVersion, Items: []MigrationItem{}}, nil
	}
	_, report, err := decodeMigratableConfigWithReport(payload, schemaVersion, versioned)
	return report, err
}

func sortedKeys[V any](m map[string]V) []string {
	keys := slices.Collect(maps.Keys(m))
	sort.Strings(keys)
	return keys
}

func migrationPeerNames(peers []peerConfigV1, out *[]string) {
	for _, peer := range peers {
		*out = append(*out, peer.Name)
		migrationPeerNames(peer.Children, out)
	}
}

func migrateV2ToV3(legacy configV2, from int) (Config, MigrationReport, error) {
	report := MigrationReport{FromSchemaVersion: from, ToSchemaVersion: CurrentSchemaVersion, Items: []MigrationItem{}}
	cfg := Config{
		SchemaVersion: CurrentSchemaVersion,
		Revision:      legacy.Revision,
		Node: NodeConfig{
			NodeID:            legacy.Node.NodeID,
			DisplayName:       legacy.Node.DisplayName,
			PublicKey:         legacy.Node.PublicKey,
			RendrPersistentID: legacy.Node.RendrPersistentID,
			RendrInstanceID:   legacy.Node.RendrInstanceID,
			RendrCapable:      legacy.Node.RendrCapable,
			Disabled:          legacy.Node.Disabled,
			DisabledCause:     legacy.Node.DisabledCause,
		},
		System: settings.Config{
			DataDir:          legacy.System.DataDir,
			LogLevel:         legacy.System.LogLevel,
			MaxPathHops:      legacy.System.MaxNestedDepth,
			MaxResponseNodes: legacy.System.MaxResponseNodes,
			MaxResponseBytes: legacy.System.MaxResponseBytes,
			MaxCacheEntries:  legacy.System.MaxCacheEntries,
			MaxFetchFanOut:   legacy.System.MaxFetchFanOut,
		},
		Users:        legacy.Users,
		Rules:        legacy.Rules,
		DNS:          legacy.DNS,
		GeoData:      legacy.GeoData,
		RemoteNodes:  legacy.RemoteNodes,
		Connectivity: legacy.Connectivity,
		VPN:          legacy.VPN,
	}

	var peers []string
	migrationPeerNames(legacy.Peers, &peers)
	report.addIDs(MigrationPeersDropped, peers)
	report.addIDs(MigrationXrayProfilesDropped, sortedKeys(legacy.XrayProfiles))
	report.addIDs(MigrationCarrierProfilesDropped, sortedKeys(legacy.CarrierProfiles))
	report.addIDs(MigrationPeerTrustDropped, sortedKeys(legacy.PeerTrust))
	report.addIDs(MigrationNodeEgressGrantsDropped, sortedKeys(legacy.NodeEgressGrants))
	report.addIDs(MigrationNodeSecurityDropped, sortedKeys(legacy.NodeSecurity))
	report.addIDs(MigrationForwardingDropped, sortedKeys(legacy.Forwarding))
	report.add(MigrationCredentialLedgerDropped, nil, len(legacy.PeerCredentialQuarantines))
	if legacy.Node.Role != "" {
		report.add(MigrationNodeRoleDropped, nil, 1)
	}

	droppedRoutes := migrateRouteIntents(legacy, &cfg, &report)
	droppedInbounds := migrateInbounds(legacy, &cfg, &report, droppedRoutes)
	migrateRouteReferences(&cfg, &report, droppedRoutes, droppedInbounds)

	normalize(&cfg)
	if err := Validate(cfg); err != nil {
		return Config{}, MigrationReport{}, configErrorf("config.migration_invalid: %w", err)
	}
	return cfg, report, nil
}

func migrateRouteIntents(legacy configV2, cfg *Config, report *MigrationReport) map[string]bool {
	dropped := map[string]bool{}
	var peak, invalid, reduced []string
	for _, id := range sortedKeys(legacy.RouteIntents) {
		old := legacy.RouteIntents[id]
		if old.Strategy == "peak" || len(old.PeakTargets) != 0 {
			peak = append(peak, id)
			dropped[id] = true
			continue
		}
		intent := RouteIntent{
			ID:             old.ID,
			Name:           old.Name,
			Enabled:        old.Enabled,
			TerminalNodeID: old.TerminalNodeID,
			Networks:       slices.Clone(old.Networks),
			Strategy:       route.Strategy(old.Strategy),
		}
		resolvable := true
		if len(old.Paths) == 0 {
			// A version 1 intent was one direct path to its terminal.
			intent.Paths = []RoutePath{{ID: "direct", Hops: []RouteHop{{NodeID: old.TerminalNodeID}}}}
		} else {
			for _, path := range old.Paths {
				hops := make([]RouteHop, 0, len(path.Hops))
				for _, hop := range path.Hops {
					if _, err := identity.ParseNodeID(hop.NodeID); err != nil {
						resolvable = false
					}
					hops = append(hops, RouteHop{NodeID: hop.NodeID})
				}
				intent.Paths = append(intent.Paths, RoutePath{ID: path.ID, Hops: hops})
			}
		}
		if !resolvable || validateRouteIntent(*cfg, intent) != nil {
			invalid = append(invalid, id)
			dropped[id] = true
			continue
		}
		if cfg.RouteIntents == nil {
			cfg.RouteIntents = map[string]RouteIntent{}
		}
		cfg.RouteIntents[id] = intent
		reduced = append(reduced, id)
	}
	report.addIDs(MigrationRoutePeakDropped, peak)
	report.addIDs(MigrationRouteInvalidDropped, invalid)
	report.addIDs(MigrationRoutePathsReduced, reduced)
	return dropped
}

func migrationInboundID(in inboundConfigV2) string {
	if in.ID != "" {
		return in.ID
	}
	return in.Kind
}

func migrateInbounds(legacy configV2, cfg *Config, report *MigrationReport, droppedRoutes map[string]bool) map[string]bool {
	dropped := map[string]bool{}
	var socks, carriers, exitPeers, unbound, droppedIDs []string
	for _, old := range legacy.Inbounds {
		id := migrationInboundID(old)
		in := InboundConfig{
			Kind:          old.Kind,
			Purpose:       old.Purpose,
			Listen:        old.Listen,
			Enabled:       old.Enabled,
			CertificateID: old.CertificateID,
			RouteIntentID: old.RouteIntentID,
			ManagedUsers:  old.ManagedUsers,
			DisabledCause: old.DisabledCause,
			ID:            old.ID,
			Name:          old.Name,
			Protocol:      old.Protocol,
		}
		if old.Native != nil {
			in.Native = &NativeInbound{Settings: old.Native.Settings, StreamSettings: old.Native.StreamSettings, Sniffing: old.Native.Sniffing}
		}
		if in.Purpose == "" {
			switch old.Kind {
			case "socks", "http", "mixed":
				in.Purpose = "user"
			case "node-vless":
				in.Purpose = "node"
			}
		}
		switch {
		case old.CarrierProfileID != "":
			moved, ok := migrateCarrierInbound(old, legacy.CarrierProfiles[old.CarrierProfileID], in)
			if !ok {
				droppedIDs = append(droppedIDs, id)
				dropped[id] = true
				continue
			}
			in = moved
			carriers = append(carriers, id)
		case old.ID == "" && old.Kind == "socks":
			converted, ok := migrateSOCKSInbound(old, legacy.XrayProfiles[old.XrayProfileID], in)
			if !ok {
				droppedIDs = append(droppedIDs, id)
				dropped[id] = true
				continue
			}
			in = converted
			socks = append(socks, id)
		}
		if old.ExitPeer != "" {
			// The peer that carried this listener's traffic is gone. Exiting
			// locally instead would change where its traffic leaves.
			if in.Enabled {
				in.Enabled = false
				in.DisabledCause = MigrationExitPeerRemovedCause
			}
			exitPeers = append(exitPeers, id)
		}
		if in.RouteIntentID != "" && droppedRoutes[in.RouteIntentID] {
			in.RouteIntentID = ""
			if in.Enabled {
				in.Enabled = false
				in.DisabledCause = MigrationInboundRouteDroppedCause
			}
			unbound = append(unbound, id)
		}
		if validateInbound(in) != nil {
			droppedIDs = append(droppedIDs, id)
			dropped[id] = true
			continue
		}
		cfg.Inbounds = append(cfg.Inbounds, in)
	}
	report.addIDs(MigrationInboundSOCKSConverted, socks)
	report.addIDs(MigrationInboundCarrierMoved, carriers)
	report.addIDs(MigrationInboundExitPeerRemoved, exitPeers)
	report.addIDs(MigrationInboundRouteUnbound, unbound)
	report.addIDs(MigrationInboundDropped, droppedIDs)
	return dropped
}

// migrateSOCKSInbound turns the historical user SOCKS listener, whose
// password lived in an Xray profile, into an explicit native inbound with
// the same ID and credentials.
func migrateSOCKSInbound(old inboundConfigV2, profile xrayProfileV1, in InboundConfig) (InboundConfig, bool) {
	if profile.Kind != "socks" || profile.SOCKS == nil || profile.SOCKS.Username == "" || profile.SOCKS.Password == "" {
		return InboundConfig{}, false
	}
	settings, err := json.Marshal(map[string]any{
		"auth":     "password",
		"accounts": []map[string]string{{"user": profile.SOCKS.Username, "pass": profile.SOCKS.Password}},
		"udp":      false,
	})
	if err != nil {
		return InboundConfig{}, false
	}
	in.Kind = ""
	in.ID = old.Kind
	in.Protocol = "socks"
	in.Purpose = "user"
	in.Native = &NativeInbound{Settings: settings}
	return in, true
}

// migrateCarrierInbound moves the protocol and transport of a carrier
// profile onto the inbound that referenced it. The profile's shared account
// credential and Shadowsocks server key are not moved: node accounts are
// derived from realm keys. The inbound stream settings are moved whole, so a
// REALITY inbound keeps its own server private key; like every native block
// it stays private configuration and never enters a read view.
func migrateCarrierInbound(old inboundConfigV2, profile carrierProfileV2, in InboundConfig) (InboundConfig, bool) {
	if !slices.Contains(NodeInboundProtocols, profile.Protocol) || old.ID == "" || in.Purpose != "node" && in.Purpose != "both" {
		return InboundConfig{}, false
	}
	in.Kind = ""
	in.Protocol = profile.Protocol
	in.CertificateID = profile.CertificateID
	in.Native = nil
	if len(profile.InboundStreamSettings) != 0 && string(profile.InboundStreamSettings) != "null" {
		in.Native = &NativeInbound{StreamSettings: append(json.RawMessage(nil), profile.InboundStreamSettings...)}
	}
	return in, true
}

func migrateRouteReferences(cfg *Config, report *MigrationReport, droppedRoutes, droppedInbounds map[string]bool) {
	var users, blocked, ingress []string
	for _, id := range sortedKeys(cfg.Users) {
		user := cfg.Users[id]
		changed := false
		if user.RouteIntentID != "" && droppedRoutes[user.RouteIntentID] {
			user.RouteIntentID = ""
			user.Enabled = false
			users = append(users, id)
			changed = true
		}
		if kept := slices.DeleteFunc(slices.Clone(user.InboundIDs), func(inbound string) bool { return droppedInbounds[inbound] }); len(kept) != len(user.InboundIDs) {
			user.InboundIDs = kept
			changed = true
		}
		if changed {
			cfg.Users = maps.Clone(cfg.Users)
			cfg.Users[id] = user
		}
	}
	for _, id := range sortedKeys(cfg.Rules) {
		rule := cfg.Rules[id]
		changed := false
		if rule.Action == "route" && droppedRoutes[rule.RouteIntentID] {
			// Falling back to the default exit could send traffic out where
			// the operator chose not to; blocking fails closed.
			rule.Action = "block"
			rule.RouteIntentID = ""
			blocked = append(blocked, id)
			changed = true
		}
		if len(rule.Ingress) != 0 {
			kept := slices.DeleteFunc(slices.Clone(rule.Ingress), func(inbound string) bool { return droppedInbounds[inbound] })
			if len(kept) != len(rule.Ingress) {
				rule.Ingress = kept
				if len(kept) == 0 {
					// An empty selector would widen the rule to every listener.
					rule.Ingress = nil
					rule.Enabled = false
					ingress = append(ingress, id)
				}
				changed = true
			}
		}
		if changed {
			cfg.Rules = maps.Clone(cfg.Rules)
			cfg.Rules[id] = rule
		}
	}
	report.addIDs(MigrationUserRouteDisabled, users)
	report.addIDs(MigrationRuleRouteBlocked, blocked)
	report.addIDs(MigrationRuleIngressDisabled, ingress)
}

// String renders a report as one line per item for logs.
func (r MigrationReport) String() string {
	out := fmt.Sprintf("config migrated from schema %d to %d", r.FromSchemaVersion, r.ToSchemaVersion)
	for _, item := range r.Items {
		out += fmt.Sprintf("; %s (%d)", item.Code, item.Count)
	}
	return out
}

// MigrationWarnings is the report of the most recent schema migration as
// shown to operators. Found is false when no pre-migration document is kept.
type MigrationWarnings struct {
	Found  bool
	Report MigrationReport
	Err    error
}

// Items returns the operator-facing warnings: the report items, or one item
// saying the report could not be recomputed.
func (w MigrationWarnings) Items() []MigrationItem {
	if !w.Found {
		return []MigrationItem{}
	}
	if w.Err != nil {
		return []MigrationItem{{Code: "config.migration.report_unavailable", Message: "the retained pre-migration document could not be read"}}
	}
	return w.Report.Items
}

// StoreMigrationWarnings recomputes the report of the most recent migration
// from the retained pre-migration document of a state store.
func StoreMigrationWarnings(store *statestore.Store) MigrationWarnings {
	if store == nil {
		return MigrationWarnings{}
	}
	payload, err := store.Read(statestore.PreMigrationConfig, maxConfigFileBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return MigrationWarnings{}
	}
	return migrationWarnings(payload, err)
}

// PathMigrationWarnings is StoreMigrationWarnings for a path configuration.
func PathMigrationWarnings(configPath string) MigrationWarnings {
	payload, err := readSecureFile(configPath + preMigrationConfigSuffix)
	if errors.Is(err, fs.ErrNotExist) {
		return MigrationWarnings{}
	}
	return migrationWarnings(payload, err)
}

func migrationWarnings(payload []byte, readErr error) MigrationWarnings {
	defer clear(payload)
	if readErr != nil {
		return MigrationWarnings{Found: true, Err: readErr}
	}
	report, err := MigrationReportFor(payload)
	return MigrationWarnings{Found: true, Report: report, Err: err}
}
