package configstore

// RouteIntentAssurance reports which authentication protects traffic sent
// through a route intent. Node sessions are removed: every route, a path
// intent or one whose terminal peer still has a node-security binding,
// relies on Xray's own authentication of the carrier and nothing more.
func RouteIntentAssurance(Config, RouteIntent) string {
	return "xray_bearer"
}
