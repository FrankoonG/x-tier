package configstore

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/FrankoonG/x-tier/internal/statestore"
)

func TestNativeCertificateInjectionIsValidatedBeforePublication(t *testing.T) {
	path, err := CanonicalPath(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	store, err := statestore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.EnsurePanelTLS([]string{"localhost"}, []string{"localhost"}); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	in := nativeSOCKS("secure-proxy", "127.0.0.1:19001")
	in.CertificateID = "panel-default"
	cfg.NodeInbound = []InboundConfig{in}
	if err := ValidateCertificateReferences(cfg, store); err != nil {
		t.Fatal("valid injected native TLS was rejected", err)
	}
	cfg.NodeInbound[0].Native.StreamSettings = json.RawMessage(`{"security":"none","tlsSettings":{"minVersion":"1.0"}}`)
	// The raw block alone has no TLS security; the managed certificate enables
	// it at runtime. Both draft and publication callers use this same check.
	if err := Validate(cfg); err != nil {
		t.Fatal("fixture shape unexpectedly rejected", err)
	}
	if ValidateCertificateReferences(cfg, store) == nil {
		t.Fatal("certificate injection permitted invalid TLS policy")
	}
	if SaveStore(store, cfg) == nil {
		t.Fatal("invalid injected transport reached persistent configuration")
	}
	if _, err := store.ReadConfig(4096); err == nil {
		t.Fatal("rejected configuration was published")
	}
}
