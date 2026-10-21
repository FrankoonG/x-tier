package configstore

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/xraynative"
)

// CertificateSource returns fresh PEM buffers from the private inventory.
// The private key is consumed only in memory, never added to Config or views.
type CertificateSource interface {
	LoadCertificate(string) (certificatePEM, privateKeyPEM []byte, err error)
	LoadTrustAnchors(string) ([]byte, error)
}

var certificateIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
var tlsDNSLabel = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func ValidCertificateID(id string) bool { return certificateIDPattern.MatchString(id) }

func ValidateVLESSTransport(profile VLESSProfile) error {
	if profile.Transport != "tcp" || profile.Flow != "" {
		return errors.New("only VLESS/TCP without flow is supported")
	}
	switch profile.Security {
	case "none":
		if !profile.AllowInsecurePlaintext {
			return errors.New("plaintext VLESS requires explicit opt-in")
		}
		if profile.ServerName != "" || profile.CACertificateID != "" {
			return errors.New("plaintext VLESS cannot have TLS settings")
		}
	case "tls":
		if profile.AllowInsecurePlaintext {
			return errors.New("TLS cannot enable plaintext opt-in")
		}
		if !validTLSServerName(profile.ServerName) {
			return errors.New("TLS requires a valid server name or IP address")
		}
		if profile.CACertificateID != "" && !ValidCertificateID(profile.CACertificateID) {
			return errors.New("TLS trust certificate ID is invalid")
		}
	default:
		return errors.New("VLESS security must be none or tls")
	}
	return nil
}

func validTLSServerName(name string) bool {
	if name == "" || name != strings.TrimSpace(name) {
		return false
	}
	if net.ParseIP(name) != nil {
		return true
	}
	name = strings.TrimSuffix(name, ".")
	if len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !tlsDNSLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func ValidateTLSListenEndpoint(address string) error {
	host, portText, err := net.SplitHostPort(address)
	if err != nil || net.ParseIP(host) == nil {
		return errors.New("TLS listen address must be an IP literal and port")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return errors.New("TLS listen port is invalid")
	}
	return nil
}

func ValidateTLSRemoteEndpoint(address string) error {
	host, portText, err := net.SplitHostPort(address)
	if err != nil || !validTLSServerName(host) {
		return errors.New("TLS peer address must be a hostname or IP and port")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return errors.New("TLS peer port is invalid")
	}
	return nil
}

// CertificateReferences includes inactive and unused configuration records.
// Callers deleting inventory entries also check the last-known-good config.
func CertificateReferences(cfg Config, id string) []string {
	var refs []string
	for _, inbound := range cfg.NodeInbound {
		if inbound.CertificateID == id && id != "" {
			refs = append(refs, "inbound:"+EffectiveInboundID(inbound))
		}
	}
	for profileID, profile := range cfg.XrayProfiles {
		if profile.VLESS != nil && profile.VLESS.CACertificateID == id && id != "" {
			refs = append(refs, "profile:"+profileID+":trust")
		}
	}
	sort.Strings(refs)
	return refs
}

// ValidateCertificateReferences must run inside the configuration publication
// lock. Inventory deletion takes that same lock before its inventory CAS.
func ValidateCertificateReferences(cfg Config, source CertificateSource) error {
	for _, inbound := range cfg.NodeInbound {
		if inbound.CertificateID == "" {
			continue
		}
		if !ValidCertificateID(inbound.CertificateID) {
			return configErrorf("config.certificate_id_invalid")
		}
		if source == nil {
			return configErrorf("config.certificate_unavailable: %s", inbound.CertificateID)
		}
		certificate, key, err := source.LoadCertificate(inbound.CertificateID)
		if err == nil {
			err = ValidateServerCertificate(certificate, key, time.Now())
		}
		if err == nil && inbound.Native != nil {
			// Validate the material's interaction with the actual native transport,
			// not just the two parts separately. Injecting a certificate enables
			// TLS and can expose invalid minimum versions or conflicting security.
			_, buildErr := xraynative.Build(xraynative.Config{
				Protocol: EffectiveInboundProtocol(inbound), Listen: inbound.Listen, Tag: InboundRuntimeTag(inbound),
				Settings: inbound.Native.Settings, StreamSettings: inbound.Native.StreamSettings, Sniffing: inbound.Native.Sniffing,
				TLSCertificate: certificate, TLSPrivateKey: key,
			})
			if buildErr != nil {
				clear(key)
				return configErrorf("config.inbound_native_invalid")
			}
		}
		clear(key)
		if err != nil {
			return configErrorf("config.certificate_invalid: %s", inbound.CertificateID)
		}
	}
	for _, profile := range cfg.XrayProfiles {
		if profile.VLESS == nil || profile.VLESS.CACertificateID == "" {
			continue
		}
		id := profile.VLESS.CACertificateID
		if !ValidCertificateID(id) {
			return configErrorf("config.certificate_id_invalid")
		}
		if source == nil {
			return configErrorf("config.certificate_unavailable: %s", id)
		}
		certificate, err := source.LoadTrustAnchors(id)
		if err == nil {
			err = ValidateTrustCertificates(certificate, time.Now())
		}
		if err != nil {
			return configErrorf("config.certificate_invalid: %s", id)
		}
	}
	return nil
}

func ParseCertificatesPEM(data []byte) ([]*x509.Certificate, error) {
	var certificates []*x509.Certificate
	for len(bytes.TrimSpace(data)) != 0 {
		data = bytes.TrimSpace(data)
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("invalid certificate PEM")
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("invalid certificate PEM")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("invalid certificate")
		}
		certificates = append(certificates, certificate)
		data = rest
	}
	if len(certificates) == 0 {
		return nil, errors.New("certificate is required")
	}
	return certificates, nil
}

func certificateCurrent(certificate *x509.Certificate, now time.Time) bool {
	return !now.Before(certificate.NotBefore) && !now.After(certificate.NotAfter)
}

func serverAuthAllowed(certificate *x509.Certificate) bool {
	if len(certificate.ExtKeyUsage) == 0 {
		return true
	}
	for _, usage := range certificate.ExtKeyUsage {
		if usage == x509.ExtKeyUsageAny || usage == x509.ExtKeyUsageServerAuth {
			return true
		}
	}
	return false
}

func ValidateServerCertificate(certificatePEM, keyPEM []byte, now time.Time) error {
	if _, err := tls.X509KeyPair(certificatePEM, keyPEM); err != nil {
		return errors.New("certificate and private key do not match")
	}
	certificates, err := ParseCertificatesPEM(certificatePEM)
	if err != nil {
		return err
	}
	leaf := certificates[0]
	if leaf.IsCA || !serverAuthAllowed(leaf) || (len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0) {
		return errors.New("a server certificate with a subject alternative name is required")
	}
	for i, certificate := range certificates {
		if !certificateCurrent(certificate, now) {
			return errors.New("certificate is expired or not yet valid")
		}
		if i+1 < len(certificates) && certificate.CheckSignatureFrom(certificates[i+1]) != nil {
			return errors.New("certificate chain is invalid")
		}
	}
	return nil
}

// A selected self-signed server certificate can be an explicit trust anchor.
// This never disables hostname, time, key-usage or signature verification.
func ValidateTrustCertificates(certificatePEM []byte, now time.Time) error {
	certificates, err := ParseCertificatesPEM(certificatePEM)
	if err != nil {
		return err
	}
	for _, certificate := range certificates {
		if !certificateCurrent(certificate, now) {
			return errors.New("trust certificate is expired or not yet valid")
		}
		if certificate.IsCA {
			if !certificate.BasicConstraintsValid || (certificate.KeyUsage != 0 && certificate.KeyUsage&x509.KeyUsageCertSign == 0) {
				return errors.New("certificate cannot sign certificates")
			}
			continue
		}
		if !bytes.Equal(certificate.RawIssuer, certificate.RawSubject) || !serverAuthAllowed(certificate) ||
			certificate.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature) != nil {
			return fmt.Errorf("trust certificate must be a CA or self-signed server certificate")
		}
	}
	return nil
}
