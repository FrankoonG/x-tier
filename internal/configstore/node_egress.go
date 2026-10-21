package configstore

import "strings"

// NodeEgressGrantKey preserves every existing TCP key. UDP requires its own
// explicit record; adding support never broadens a persisted TCP permission.
func NodeEgressGrantKey(sourceNodeID, network string) (string, error) {
	if sourceNodeID == "" || strings.TrimSpace(sourceNodeID) != sourceNodeID {
		return "", configErrorf("config.node_egress_grant_source_mismatch")
	}
	switch network {
	case "tcp":
		return sourceNodeID, nil
	case "udp":
		return sourceNodeID + "/udp", nil
	default:
		return "", configErrorf("config.node_egress_grant_network_invalid")
	}
}

// LookupNodeEgressGrant verifies both identity fields, not just the map key:
// historical opaque node IDs can themselves contain the UDP suffix.
func LookupNodeEgressGrant(grants map[string]NodeEgressGrant, sourceNodeID, network string) (NodeEgressGrant, bool) {
	key, err := NodeEgressGrantKey(sourceNodeID, network)
	if err != nil {
		return NodeEgressGrant{}, false
	}
	grant, found := grants[key]
	if !found || grant.SourceNodeID != sourceNodeID || grant.Network != network {
		return NodeEgressGrant{}, false
	}
	return grant, true
}

func HasNodeEgressGrants(grants map[string]NodeEgressGrant, sourceNodeID string) bool {
	_, tcp := LookupNodeEgressGrant(grants, sourceNodeID, "tcp")
	_, udp := LookupNodeEgressGrant(grants, sourceNodeID, "udp")
	return tcp || udp
}

// PutNodeEgressGrant refuses a key collision rather than overwriting another
// source's permission. CIDR/port and peer admission validation remains part of
// the enclosing whole-configuration transaction.
func PutNodeEgressGrant(grants map[string]NodeEgressGrant, grant NodeEgressGrant) error {
	key, err := NodeEgressGrantKey(grant.SourceNodeID, grant.Network)
	if err != nil {
		return err
	}
	if grants == nil {
		return configErrorf("config.node_egress_grant_invalid")
	}
	if existing, found := grants[key]; found && (existing.SourceNodeID != grant.SourceNodeID || existing.Network != grant.Network) {
		return configErrorf("config.node_egress_grant_key_collision")
	}
	grant.AllowCIDRs = append([]string(nil), grant.AllowCIDRs...)
	grant.AllowPrivateCIDRs = append([]string(nil), grant.AllowPrivateCIDRs...)
	grant.DenyCIDRs = append([]string(nil), grant.DenyCIDRs...)
	grant.AllowPorts = append([]EgressPortRange(nil), grant.AllowPorts...)
	grants[key] = grant
	return nil
}

// Empty network revokes every network for this exact source. An explicit
// network revokes only that permission, never the other protocol or a node
// whose opaque ID happens to equal a generated UDP key.
func RevokeNodeEgressGrants(grants map[string]NodeEgressGrant, sourceNodeID, network string) (int, error) {
	if network != "" {
		key, err := NodeEgressGrantKey(sourceNodeID, network)
		if err != nil {
			return 0, err
		}
		if _, found := LookupNodeEgressGrant(grants, sourceNodeID, network); !found {
			return 0, nil
		}
		delete(grants, key)
		return 1, nil
	}
	if _, err := NodeEgressGrantKey(sourceNodeID, "tcp"); err != nil {
		return 0, err
	}
	var keys []string
	for key, grant := range grants {
		if grant.SourceNodeID != sourceNodeID {
			continue
		}
		canonical, err := NodeEgressGrantKey(grant.SourceNodeID, grant.Network)
		if err != nil {
			return 0, err
		}
		if canonical != key {
			return 0, configErrorf("config.node_egress_grant_source_mismatch")
		}
		keys = append(keys, key)
	}
	for _, key := range keys {
		delete(grants, key)
	}
	return len(keys), nil
}
