package statestore

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"math/big"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const tlsInventoryLimit = 4 << 20
const tlsEnrollmentMarker = "xtier-tls-enrolled-v1\n"
const MaxTLSCertificates = 32

var ErrTLSInvalid = errors.New("certificate is invalid")
var ErrTLSUnavailable = errors.New("certificate inventory is unavailable")
var ErrTLSExists = errors.New("certificate already exists")
var ErrTLSUnknown = errors.New("certificate does not exist")
var ErrTLSInUse = errors.New("certificate is in use")
var ErrTLSRevisionConflict = errors.New("certificate revision changed")
var tlsIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
var tlsDNSPattern = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// TLSInventory is private state. Only PublicTLSCertificate may cross an API.
type TLSInventory struct {
	Version      int                             `json:"version"`
	Revision     int64                           `json:"revision"`
	Certificates map[string]TLSCertificateRecord `json:"certificates"`
	Bindings     map[string]string               `json:"bindings"`
	PanelHosts   []string                        `json:"panel_hosts"`
}

type TLSCertificateRecord struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	CertificatePEM string `json:"certificate_pem"`
	PrivateKeyPEM  string `json:"private_key_pem,omitempty"`
}

type PublicTLSCertificate struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	Domains           []string  `json:"domains"`
	Issuer            string    `json:"issuer"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	FingerprintSHA256 string    `json:"fingerprint_sha256"`
	SelfSigned        bool      `json:"self_signed"`
	HasPrivateKey     bool      `json:"has_private_key"`
	CertificatePEM    string    `json:"certificate_pem"`
	InUseBy           []string  `json:"in_use_by"`
}

func ValidTLSID(id string) bool { return tlsIDPattern.MatchString(id) }

func validTLSName(name string) bool {
	return utf8.ValidString(name) && strings.TrimSpace(name) != "" && utf8.RuneCountInString(name) <= 128
}

// Explicit hosts are identities, never URLs, paths, ports, or a wildcard bind.
func NormalizeTLSHosts(hosts []string) ([]string, error) {
	if len(hosts) == 0 || len(hosts) > 32 {
		return nil, ErrTLSInvalid
	}
	set := map[string]bool{}
	for _, host := range hosts {
		if host != strings.TrimSpace(host) || host == "" {
			return nil, ErrTLSInvalid
		}
		if ip := net.ParseIP(host); ip != nil {
			if ip.IsUnspecified() {
				return nil, ErrTLSInvalid
			}
			set[ip.String()] = true
			continue
		}
		if len(host) > 253 {
			return nil, ErrTLSInvalid
		}
		for _, label := range strings.Split(host, ".") {
			if !tlsDNSPattern.MatchString(label) {
				return nil, ErrTLSInvalid
			}
		}
		set[strings.ToLower(host)] = true
	}
	result := make([]string, 0, len(set))
	for host := range set {
		result = append(result, host)
	}
	sort.Strings(result)
	return result, nil
}

func parseTLSRecord(record TLSCertificateRecord, requireCurrent bool) (*x509.Certificate, *tls.Certificate, error) {
	if !ValidTLSID(record.ID) || !validTLSName(record.Name) || len(record.CertificatePEM) > 64<<10 || len(record.PrivateKeyPEM) > 16<<10 {
		return nil, nil, ErrTLSInvalid
	}
	rest := []byte(record.CertificatePEM)
	var certificates []*x509.Certificate
	for len(bytes.TrimSpace(rest)) > 0 {
		rest = bytes.TrimSpace(rest)
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, nil, ErrTLSInvalid
		}
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, nil, ErrTLSInvalid
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, ErrTLSInvalid
		}
		if requireCurrent && (time.Now().Before(certificate.NotBefore) || !time.Now().Before(certificate.NotAfter)) {
			return nil, nil, ErrTLSInvalid
		}
		certificates = append(certificates, certificate)
		if len(certificates) > 8 {
			return nil, nil, ErrTLSInvalid
		}
	}
	if len(certificates) == 0 {
		return nil, nil, ErrTLSInvalid
	}
	leaf := certificates[0]
	if record.PrivateKeyPEM == "" {
		for _, certificate := range certificates {
			if !validTrustAnchor(certificate) {
				return nil, nil, ErrTLSInvalid
			}
		}
		return leaf, nil, nil
	}
	for index := 0; index+1 < len(certificates); index++ {
		if certificates[index].CheckSignatureFrom(certificates[index+1]) != nil {
			return nil, nil, ErrTLSInvalid
		}
	}
	keyBlock, trailing := pem.Decode([]byte(record.PrivateKeyPEM))
	if keyBlock == nil || !bytes.HasPrefix(bytes.TrimSpace([]byte(record.PrivateKeyPEM)), []byte("-----BEGIN "+keyBlock.Type+"-----")) || len(keyBlock.Headers) != 0 || len(bytes.TrimSpace(trailing)) != 0 {
		return nil, nil, ErrTLSInvalid
	}
	pair, err := tls.X509KeyPair([]byte(record.CertificatePEM), []byte(record.PrivateKeyPEM))
	if err != nil {
		return nil, nil, ErrTLSInvalid
	}
	pair.Leaf = leaf
	return leaf, &pair, nil
}

func ValidateTLSCertificate(record TLSCertificateRecord) error {
	_, _, err := parseTLSRecord(record, true)
	return err
}

func TLSCertificateMetadata(record TLSCertificateRecord) (PublicTLSCertificate, error) {
	leaf, _, err := parseTLSRecord(record, false)
	if err != nil {
		return PublicTLSCertificate{}, err
	}
	domains := append([]string{}, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		domains = append(domains, ip.String())
	}
	digest := sha256.Sum256(leaf.Raw)
	return PublicTLSCertificate{ID: record.ID, Name: record.Name, Domains: domains, Issuer: leaf.Issuer.String(), NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, FingerprintSHA256: hex.EncodeToString(digest[:]), SelfSigned: leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil, HasPrivateKey: record.PrivateKeyPEM != "", CertificatePEM: record.CertificatePEM, InUseBy: []string{}}, nil
}

func GenerateTLSCertificate(id, name string, domains []string, days int) (TLSCertificateRecord, error) {
	if !ValidTLSID(id) || !validTLSName(name) || days < 1 || days > 825 {
		return TLSCertificateRecord{}, ErrTLSInvalid
	}
	hosts, err := NormalizeTLSHosts(domains)
	if err != nil {
		return TLSCertificateRecord{}, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return TLSCertificateRecord{}, ErrTLSUnavailable
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return TLSCertificateRecord{}, ErrTLSUnavailable
	}
	now := time.Now().UTC()
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: hosts[0]}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(time.Duration(days) * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	for _, host := range hosts {
		if ip := net.ParseIP(host); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, host)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return TLSCertificateRecord{}, ErrTLSUnavailable
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return TLSCertificateRecord{}, ErrTLSUnavailable
	}
	return TLSCertificateRecord{ID: id, Name: name, CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), PrivateKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}))}, nil
}

// validateTLSInventory accepts an inventory with the panel binding, or one
// without any binding: a node whose panel never started may hold the
// certificates x-tier generated for its own node inbounds (11 §8.2), and
// EnsurePanelTLS adds the panel binding when the panel first starts.
func validateTLSInventory(inventory *TLSInventory) error {
	if inventory == nil || inventory.Version != 1 || inventory.Revision < 0 || inventory.Revision > 9007199254740990 || len(inventory.Certificates) > MaxTLSCertificates || inventory.Bindings == nil {
		return ErrTLSUnavailable
	}
	for id, record := range inventory.Certificates {
		if id != record.ID {
			return ErrTLSUnavailable
		}
		if _, _, err := parseTLSRecord(record, false); err != nil {
			return ErrTLSUnavailable
		}
	}
	if len(inventory.Bindings) == 0 {
		if len(inventory.PanelHosts) != 0 {
			return ErrTLSUnavailable
		}
		return nil
	}
	if len(inventory.Certificates) == 0 {
		return ErrTLSUnavailable
	}
	if _, err := NormalizeTLSHosts(inventory.PanelHosts); err != nil {
		return ErrTLSUnavailable
	}
	if len(inventory.Bindings) != 1 || inventory.Bindings["panel"] == "" {
		return ErrTLSUnavailable
	}
	if _, exists := inventory.Certificates[inventory.Bindings["panel"]]; !exists {
		return ErrTLSUnavailable
	}
	return nil
}

func (s *Store) ReadTLSInventory() (*TLSInventory, error) {
	marker, markerErr := s.Read(TLSEnrollment, int64(len(tlsEnrollmentMarker)))
	payload, err := s.Read(TLSCertificates, tlsInventoryLimit)
	if errors.Is(markerErr, fs.ErrNotExist) && errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if markerErr != nil || err != nil || string(marker) != tlsEnrollmentMarker {
		return nil, ErrTLSUnavailable
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var inventory TLSInventory
	if !uniqueTLSJSON(payload) || !exactTLSFields(payload) || decoder.Decode(&inventory) != nil || decoder.Decode(new(any)) != io.EOF || validateTLSInventory(&inventory) != nil {
		return nil, ErrTLSUnavailable
	}
	return &inventory, nil
}

func exactTLSFields(payload []byte) bool {
	var root map[string]json.RawMessage
	if json.Unmarshal(payload, &root) != nil || len(root) != 5 {
		return false
	}
	for _, key := range []string{"version", "revision", "certificates", "bindings", "panel_hosts"} {
		if root[key] == nil {
			return false
		}
	}
	var records map[string]map[string]json.RawMessage
	if json.Unmarshal(root["certificates"], &records) != nil {
		return false
	}
	for _, record := range records {
		if len(record) < 3 || len(record) > 4 {
			return false
		}
		for _, key := range []string{"id", "name", "certificate_pem"} {
			if record[key] == nil {
				return false
			}
		}
		if len(record) == 4 && record["private_key_pem"] == nil {
			return false
		}
	}
	return true
}

func uniqueTLSJSON(payload []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	var visit func(int) bool
	visit = func(depth int) bool {
		if depth > 16 {
			return false
		}
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return true
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for decoder.More() {
				token, err := decoder.Token()
				key, ok := token.(string)
				if err != nil || !ok || seen[key] {
					return false
				}
				seen[key] = true
				if !visit(depth + 1) {
					return false
				}
			}
		case '[':
			for decoder.More() {
				if !visit(depth + 1) {
					return false
				}
			}
		default:
			return false
		}
		_, err = decoder.Token()
		return err == nil
	}
	if !visit(0) {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF
}

// Caller coordinates protocol config references with ConfigLock before this
// lock. Readers only observe one atomically published complete inventory.
func (s *Store) UpdateTLSInventory(expected int64, dryRun bool, change func(*TLSInventory) error) (*TLSInventory, error) {
	s.tlsMu.Lock()
	defer s.tlsMu.Unlock()
	inventory, err := s.ReadTLSInventory()
	if err != nil || inventory == nil {
		return nil, ErrTLSUnavailable
	}
	if inventory.Revision != expected {
		return nil, ErrTLSRevisionConflict
	}
	if err := change(inventory); err != nil {
		return nil, err
	}
	inventory.Revision++
	if err := validateTLSInventory(inventory); err != nil {
		return nil, err
	}
	if !dryRun {
		payload, _ := json.Marshal(inventory)
		if err := s.Replace(TLSCertificates, payload); err != nil {
			return nil, errors.Join(ErrTLSUnavailable, err)
		}
	}
	return inventory, nil
}

func (inventory *TLSInventory) AddCertificate(record TLSCertificateRecord) error {
	if _, exists := inventory.Certificates[record.ID]; exists {
		return ErrTLSExists
	}
	if len(inventory.Certificates) >= MaxTLSCertificates {
		return ErrTLSInvalid
	}
	if err := ValidateTLSCertificate(record); err != nil {
		return err
	}
	inventory.Certificates[record.ID] = record
	return nil
}

func (inventory *TLSInventory) BindPanel(id string) error {
	record, ok := inventory.Certificates[id]
	if !ok {
		return ErrTLSUnknown
	}
	if _, err := TLSRecordForServer(record, inventory.PanelHosts); err != nil {
		return err
	}
	inventory.Bindings["panel"] = id
	return nil
}

func (inventory *TLSInventory) DeleteCertificate(id string) error {
	if _, ok := inventory.Certificates[id]; !ok {
		return ErrTLSUnknown
	}
	for _, value := range inventory.Bindings {
		if value == id {
			return ErrTLSInUse
		}
	}
	delete(inventory.Certificates, id)
	return nil
}

func TLSRecordForServer(record TLSCertificateRecord, hosts []string) (*tls.Certificate, error) {
	leaf, pair, err := parseTLSRecord(record, true)
	if err != nil || pair == nil || leaf.IsCA {
		return nil, ErrTLSInvalid
	}
	if len(leaf.ExtKeyUsage) > 0 {
		serverAuth := false
		for _, usage := range leaf.ExtKeyUsage {
			if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
				serverAuth = true
			}
		}
		if !serverAuth {
			return nil, ErrTLSInvalid
		}
	}
	for _, host := range hosts {
		if leaf.VerifyHostname(host) != nil {
			return nil, ErrTLSInvalid
		}
	}
	return pair, nil
}

func (s *Store) LoadCertificate(id string) ([]byte, []byte, error) {
	inventory, err := s.ReadTLSInventory()
	if err != nil || inventory == nil {
		return nil, nil, ErrTLSUnavailable
	}
	record, ok := inventory.Certificates[id]
	if !ok {
		return nil, nil, ErrTLSUnknown
	}
	if _, err := TLSRecordForServer(record, nil); err != nil {
		return nil, nil, err
	}
	return []byte(record.CertificatePEM), []byte(record.PrivateKeyPEM), nil
}

func (s *Store) LoadTrustAnchors(id string) ([]byte, error) {
	inventory, err := s.ReadTLSInventory()
	if err != nil || inventory == nil {
		return nil, ErrTLSUnavailable
	}
	record, ok := inventory.Certificates[id]
	if !ok {
		return nil, ErrTLSUnknown
	}
	leaf, _, err := parseTLSRecord(record, true)
	if err != nil || !validTrustAnchor(leaf) {
		return nil, ErrTLSInvalid
	}
	return []byte(record.CertificatePEM), nil
}

func validTrustAnchor(certificate *x509.Certificate) bool {
	if certificate.IsCA {
		return certificate.BasicConstraintsValid && certificate.KeyUsage&x509.KeyUsageCertSign != 0
	}
	if certificate.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature) != nil {
		return false
	}
	for _, usage := range certificate.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
			return true
		}
	}
	return false
}

func (s *Store) LoadTLSBinding(usage, hostname string) (*tls.Certificate, error) {
	inventory, err := s.ReadTLSInventory()
	if err != nil || inventory == nil {
		return nil, ErrTLSUnavailable
	}
	id := inventory.Bindings[usage]
	record, ok := inventory.Certificates[id]
	if !ok {
		return nil, ErrTLSUnknown
	}
	hosts := []string{}
	if hostname != "" {
		hosts = append(hosts, hostname)
	}
	return TLSRecordForServer(record, hosts)
}

// Bootstrap runs only under daemon lifetime ownership. No key material is
// exported, no trust is installed, and missing enrolled state never resets.
func (s *Store) EnsurePanelTLS(panelHosts, bootstrapHosts []string) error {
	hosts, err := NormalizeTLSHosts(panelHosts)
	if err != nil {
		return err
	}
	s.tlsMu.Lock()
	defer s.tlsMu.Unlock()
	inventory, err := s.ReadTLSInventory()
	if err != nil {
		return err
	}
	if inventory != nil && inventory.Bindings["panel"] == "" {
		return s.bindFirstPanelLocked(inventory, hosts, bootstrapHosts)
	}
	if inventory != nil {
		if _, err := TLSRecordForServer(inventory.Certificates[inventory.Bindings["panel"]], hosts); err != nil {
			return err
		}
		if strings.Join(inventory.PanelHosts, "\x00") != strings.Join(hosts, "\x00") {
			inventory.PanelHosts = hosts
			inventory.Revision++
			if err := validateTLSInventory(inventory); err != nil {
				return err
			}
			payload, _ := json.Marshal(inventory)
			if err := s.Replace(TLSCertificates, payload); err != nil {
				return errors.Join(ErrTLSUnavailable, err)
			}
		}
		return nil
	}
	record, err := GenerateTLSCertificate("panel-default", "Local panel", bootstrapHosts, 365)
	if err != nil {
		return err
	}
	if _, err := TLSRecordForServer(record, hosts); err != nil {
		return err
	}
	inventory = &TLSInventory{Version: 1, Revision: 0, Certificates: map[string]TLSCertificateRecord{record.ID: record}, Bindings: map[string]string{"panel": record.ID}, PanelHosts: hosts}
	if err := s.CreateExclusive(TLSEnrollment, []byte(tlsEnrollmentMarker)); err != nil {
		return errors.Join(ErrTLSUnavailable, err)
	}
	payload, _ := json.Marshal(inventory)
	if err := s.CreateExclusive(TLSCertificates, payload); err != nil {
		return errors.Join(ErrTLSUnavailable, err)
	}
	return nil
}

// bindFirstPanelLocked gives an inventory created without a panel (it holds
// only generated node inbound certificates) its first panel certificate,
// exactly as a first start would have. The caller holds tlsMu.
func (s *Store) bindFirstPanelLocked(inventory *TLSInventory, hosts, bootstrapHosts []string) error {
	id := "panel-default"
	for suffix := 2; ; suffix++ {
		if _, exists := inventory.Certificates[id]; !exists {
			break
		}
		if suffix > MaxTLSCertificates+1 {
			return ErrTLSInvalid
		}
		id = "panel-default-" + strconv.Itoa(suffix)
	}
	record, err := GenerateTLSCertificate(id, "Local panel", bootstrapHosts, 365)
	if err != nil {
		return err
	}
	if _, err := TLSRecordForServer(record, hosts); err != nil {
		return err
	}
	if err := inventory.AddCertificate(record); err != nil {
		return err
	}
	inventory.Bindings = map[string]string{"panel": id}
	inventory.PanelHosts = hosts
	inventory.Revision++
	if err := validateTLSInventory(inventory); err != nil {
		return err
	}
	payload, _ := json.Marshal(inventory)
	if err := s.Replace(TLSCertificates, payload); err != nil {
		return errors.Join(ErrTLSUnavailable, err)
	}
	return nil
}

// AddGeneratedCertificates stores certificates x-tier generated for its own
// node or both inbounds (11 §8.2: a self-signed ECDSA P-256 certificate per
// inbound, never derived from a realm key). A node without an inventory yet
// gets one without a panel binding. The records' IDs must be new.
func (s *Store) AddGeneratedCertificates(records []TLSCertificateRecord) error {
	if len(records) == 0 {
		return nil
	}
	s.tlsMu.Lock()
	defer s.tlsMu.Unlock()
	inventory, err := s.ReadTLSInventory()
	if err != nil {
		return err
	}
	created := inventory == nil
	if created {
		inventory = &TLSInventory{Version: 1, Certificates: map[string]TLSCertificateRecord{}, Bindings: map[string]string{}, PanelHosts: []string{}}
	} else {
		inventory.Revision++
	}
	for _, record := range records {
		if err := inventory.AddCertificate(record); err != nil {
			return err
		}
	}
	if err := validateTLSInventory(inventory); err != nil {
		return err
	}
	payload, _ := json.Marshal(inventory)
	if !created {
		if err := s.Replace(TLSCertificates, payload); err != nil {
			return errors.Join(ErrTLSUnavailable, err)
		}
		return nil
	}
	if err := s.CreateExclusive(TLSEnrollment, []byte(tlsEnrollmentMarker)); err != nil {
		return errors.Join(ErrTLSUnavailable, err)
	}
	if err := s.CreateExclusive(TLSCertificates, payload); err != nil {
		return errors.Join(ErrTLSUnavailable, err)
	}
	return nil
}
