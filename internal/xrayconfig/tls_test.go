package xrayconfig

import (
	"errors"

	"github.com/FrankoonG/x-tier/internal/statestore"
)

type testCertificateSource map[string]statestore.TLSCertificateRecord

func (source testCertificateSource) LoadCertificate(id string) ([]byte, []byte, error) {
	record, ok := source[id]
	if !ok {
		return nil, nil, errors.New("missing certificate")
	}
	return []byte(record.CertificatePEM), []byte(record.PrivateKeyPEM), nil
}
func (source testCertificateSource) LoadTrustAnchors(id string) ([]byte, error) {
	record, ok := source[id]
	if !ok {
		return nil, errors.New("missing certificate")
	}
	return []byte(record.CertificatePEM), nil
}

