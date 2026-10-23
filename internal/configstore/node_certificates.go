package configstore

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"strings"

	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/xraynative"
)

// nodeCertificateDays is the validity of a generated node inbound
// certificate, the longest the certificate inventory accepts. Peers pin the
// certificate itself (11 §8.3), not a name or a chain.
const nodeCertificateDays = 825

// nodeCertificateFallbackHost names a generated certificate when the inbound
// gives neither a server name nor a specific listen address; the .invalid
// TLD can never be a real site.
const nodeCertificateFallbackHost = "x-tier.invalid"

// GeneratedCertificates are the TLS certificates generated for node or both
// inbounds during one configuration mutation. They carry private keys: they
// are stored in the certificate inventory before the configuration that
// references them commits, and are never encoded, logged or returned.
type GeneratedCertificates struct {
	records []statestore.TLSCertificateRecord
}

// Reset forgets the certificates generated so far, for a mutation that runs
// again.
func (g *GeneratedCertificates) Reset() {
	if g != nil {
		g.records = nil
	}
}

// Len is the number of certificates generated so far.
func (g *GeneratedCertificates) Len() int {
	if g == nil {
		return 0
	}
	return len(g.records)
}

// Source is base with the generated certificates added, for validating a
// configuration (a dry run, or the check before they are stored) that
// references them.
func (g *GeneratedCertificates) Source(base CertificateSource) CertificateSource {
	if g.Len() == 0 {
		return base
	}
	return generatedSource{base: base, records: g.records}
}

// Store adds the generated certificates to the inventory of store.
func (g *GeneratedCertificates) Store(store *statestore.Store) error {
	if g.Len() == 0 {
		return nil
	}
	if store == nil {
		return configErrorf("config.certificate_unavailable: no certificate inventory")
	}
	if err := store.AddGeneratedCertificates(g.records); err != nil {
		return configErrorf("config.certificate_unavailable: generated certificate could not be stored")
	}
	return nil
}

type generatedSource struct {
	base    CertificateSource
	records []statestore.TLSCertificateRecord
}

func (s generatedSource) LoadCertificate(id string) ([]byte, []byte, error) {
	for _, record := range s.records {
		if record.ID == id {
			return []byte(record.CertificatePEM), []byte(record.PrivateKeyPEM), nil
		}
	}
	if s.base == nil {
		return nil, nil, statestore.ErrTLSUnavailable
	}
	return s.base.LoadCertificate(id)
}

func (s generatedSource) LoadTrustAnchors(id string) ([]byte, error) {
	if s.base == nil {
		return nil, statestore.ErrTLSUnavailable
	}
	return s.base.LoadTrustAnchors(id)
}

// ProvisionNodeServerMaterial completes the server material of a node or
// both inbound that is being created or updated (11 §8.2, 12 §11, 14
// WP2.4): REALITY key and short ID (ProvisionNodeREALITY), or, for TLS
// (VLESS, Trojan or VMess over TLS, and Hysteria 2) without a certificate,
// a self-signed ECDSA P-256 certificate generated for this inbound alone
// and recorded in generated. Nothing is derived from a realm key, so no
// member can impersonate this node's listener, and nothing changes when a
// realm rotates. previous is the inbound before an update (nil on create).
func ProvisionNodeServerMaterial(in InboundConfig, previous *InboundConfig, generated *GeneratedCertificates) (InboundConfig, error) {
	in, err := ProvisionNodeREALITY(in, previous)
	if err != nil {
		return in, err
	}
	return provisionNodeCertificate(in, generated)
}

func provisionNodeCertificate(in InboundConfig, generated *GeneratedCertificates) (InboundConfig, error) {
	if (in.Purpose != "node" && in.Purpose != "both") || in.ID == "" || in.CertificateID != "" || generated == nil {
		return in, nil
	}
	protocol := EffectiveInboundProtocol(in)
	needed := protocol == "hysteria"
	if in.Native != nil && len(in.Native.StreamSettings) > 0 {
		requires, err := xraynative.RequiresCertificate(protocol, in.Native.StreamSettings)
		if err != nil {
			// Validation refuses the block with its own code.
			return in, nil
		}
		needed = needed || requires
	}
	if !needed {
		return in, nil
	}
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		return in, configErrorf("config.inbound_server_material_unavailable")
	}
	id := "inbound-" + hex.EncodeToString(suffix)
	record, err := statestore.GenerateTLSCertificate(id, "Inbound "+in.ID, nodeCertificateHosts(in), nodeCertificateDays)
	if err != nil {
		return in, configErrorf("config.inbound_server_material_unavailable")
	}
	generated.records = append(generated.records, record)
	in.CertificateID = id
	return in, nil
}

// nodeCertificateHosts names a generated certificate after the inbound's
// TLS server name and its specific listen address, if any.
func nodeCertificateHosts(in InboundConfig) []string {
	var hosts []string
	if in.Native != nil && len(in.Native.StreamSettings) > 0 {
		var stream struct {
			TLS *struct {
				ServerName string `json:"serverName"`
			} `json:"tlsSettings"`
		}
		if json.Unmarshal(in.Native.StreamSettings, &stream) == nil && stream.TLS != nil {
			if name := strings.ToLower(strings.TrimSpace(stream.TLS.ServerName)); name != "" {
				if _, err := statestore.NormalizeTLSHosts([]string{name}); err == nil {
					hosts = append(hosts, name)
				}
			}
		}
	}
	if host, _, err := net.SplitHostPort(in.Listen); err == nil {
		if ip := net.ParseIP(host); ip != nil && !ip.IsUnspecified() {
			hosts = append(hosts, ip.String())
		}
	}
	if len(hosts) == 0 {
		hosts = []string{nodeCertificateFallbackHost}
	}
	return hosts
}
