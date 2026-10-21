package webbridge

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"sync"
	"testing"
)

var testTLSClients sync.Map

// Trust only the exact public certificate generated for this isolated test.
// Hostname, expiry, chain, and negotiated TLS remain normally verified.
func registerBridgeTLS(t *testing.T, server *Server) {
	t.Helper()
	inventory, err := server.stateStore.ReadTLSInventory()
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(inventory.Certificates[inventory.Bindings["panel"]].CertificatePEM)) {
		t.Fatal("test certificate unavailable")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	testTLSClients.Store(server.Addr(), transport)
	t.Cleanup(func() { testTLSClients.Delete(server.Addr()); transport.CloseIdleConnections() })
}

func clientForBridgeRequest(client *http.Client, request *http.Request) *http.Client {
	if request.URL.Scheme != "https" {
		return client
	}
	if transport, ok := testTLSClients.Load(request.URL.Host); ok {
		clone := *client
		clone.Transport = transport.(*http.Transport)
		return &clone
	}
	return client
}
