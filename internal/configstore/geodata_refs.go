package configstore

import (
	"encoding/hex"
	"strings"
)

func validateGeoData(cfg Config) error {
	if len(cfg.GeoData) > 16 {
		return configErrorf("config.geodata_limit")
	}
	for name, digest := range cfg.GeoData {
		if len(name) < 5 || len(name) > 64 || !strings.HasSuffix(name, ".dat") || strings.Contains(name, "..") {
			return configErrorf("config.geodata_name_invalid")
		}
		for i, c := range name {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || i > 0 && (c == '_' || c == '-' || c == '.')) {
				return configErrorf("config.geodata_name_invalid")
			}
		}
		if len(digest) != 64 || digest != strings.ToLower(digest) {
			return configErrorf("config.geodata_digest_invalid")
		}
		if _, err := hex.DecodeString(digest); err != nil {
			return configErrorf("config.geodata_digest_invalid")
		}
	}
	return nil
}
