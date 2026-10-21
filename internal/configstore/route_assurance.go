package configstore

// RouteIntentAssurance reports which authentication protects traffic sent
// through a route intent. It mirrors the CLI's route explain output: v2 path
// intents and v1 intents whose terminal peer has a node-security binding
// require a node session; other v1 intents rely on the Xray bearer only.
func RouteIntentAssurance(cfg Config, intent RouteIntent) string {
	if intent.Version == RouteIntentPathsVersion {
		return "node_session_required"
	}
	for _, binding := range cfg.NodeSecurity {
		if peer, _, ok := FindPeer(cfg.Peers, binding.PeerName); ok && peer.NodeID == intent.TerminalNodeID {
			return "node_session_required"
		}
	}
	return "xray_bearer"
}
