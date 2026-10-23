package configstore

import (
	"encoding/json"
	"testing"

	"github.com/FrankoonG/x-tier/internal/forwarding"
	"github.com/FrankoonG/x-tier/internal/publicerr"
)

// A node that configured no transit serves it and offers port mapping on
// ephemeral ports in userspace (13 §5.9).
func TestTransitDefaultsAndDocumentShape(t *testing.T) {
	cfg := DefaultConfig()
	if got := EffectiveTransit(cfg); !got.Serve || !got.PortMapping.Enabled || got.PortMapping.PortRange != nil || got.Kernel != nil {
		t.Fatalf("default transit = %+v", got)
	}
	encoded, err := EncodeDocument(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(encoded, &top) != nil {
		t.Fatal("document is not an object")
	}
	if _, present := top["transit"]; present {
		t.Fatal("an unset transit setting was written into the document")
	}
	cfg.Transit = &TransitConfig{Serve: false, PortMapping: TransitPortMapping{Enabled: true, PortRange: &forwarding.PortRange{First: 40000, Last: 40099}}}
	encoded, err = EncodeDocument(cfg)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeDocument(encoded)
	if err != nil {
		t.Fatal(err)
	}
	got := EffectiveTransit(decoded)
	if got.Serve || !got.PortMapping.Enabled || got.PortMapping.PortRange == nil || *got.PortMapping.PortRange != (forwarding.PortRange{First: 40000, Last: 40099}) {
		t.Fatalf("round trip = %+v", got)
	}
	got.PortMapping.PortRange.First = 1
	if decoded.Transit.PortMapping.PortRange.First != 40000 {
		t.Fatal("EffectiveTransit shares the port range with the configuration")
	}
}

func TestTransitValidation(t *testing.T) {
	kernel := func() *forwarding.KernelSpec {
		return &forwarding.KernelSpec{IngressInterface: "eth0", EgressInterface: "eth1", ConntrackZone: 7, FlowMark: 9, EgressPorts: forwarding.PortRange{First: 50000, Last: 50063}}
	}
	for name, test := range map[string]struct {
		transit TransitConfig
		code    string
	}{
		"ok":                {TransitConfig{Serve: true, PortMapping: TransitPortMapping{Enabled: true, PortRange: &forwarding.PortRange{First: 40000, Last: 40010}}, Kernel: kernel()}, ""},
		"privileged ports":  {TransitConfig{PortMapping: TransitPortMapping{PortRange: &forwarding.PortRange{First: 80, Last: 90}}}, "config.transit_port_range_invalid"},
		"reversed range":    {TransitConfig{PortMapping: TransitPortMapping{PortRange: &forwarding.PortRange{First: 40010, Last: 40000}}}, "config.transit_port_range_invalid"},
		"bad interface":     {TransitConfig{Kernel: &forwarding.KernelSpec{IngressInterface: "eth0;x", EgressInterface: "eth1", ConntrackZone: 7, FlowMark: 9, EgressPorts: forwarding.PortRange{First: 50000, Last: 50001}}}, "config.transit_kernel_invalid"},
		"no conntrack zone": {TransitConfig{Kernel: &forwarding.KernelSpec{IngressInterface: "eth0", EgressInterface: "eth1", FlowMark: 9, EgressPorts: forwarding.PortRange{First: 50000, Last: 50001}}}, "config.transit_kernel_invalid"},
		"overlapping ports": {TransitConfig{PortMapping: TransitPortMapping{PortRange: &forwarding.PortRange{First: 50010, Last: 50100}}, Kernel: kernel()}, "config.transit_kernel_ports_overlap"},
	} {
		cfg := DefaultConfig()
		transit := test.transit
		cfg.Transit = &transit
		err := Validate(cfg)
		if test.code == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if publicerr.Code(err, "") != test.code {
			t.Errorf("%s: %v, want %s", name, err, test.code)
		}
	}
}
