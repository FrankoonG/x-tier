package routingpolicy

// GeoDataAssetName reports which protected geodata file a rule target reads.
// It applies the same reference grammar as the compiler (geoip:, geosite:,
// ext:<file>:<tag>) and returns false for literal targets and for references
// the compiler would reject.
func GeoDataAssetName(ruleType, target string) (string, bool) {
	if !geoTarget(target) {
		return "", false
	}
	kind := ""
	switch ruleType {
	case "domain":
		kind = "domain"
	case "ip":
		kind = "ip"
	default:
		return "", false
	}
	name, _, _, _, err := geoReference(target, kind)
	if err != nil {
		return "", false
	}
	return name, true
}
