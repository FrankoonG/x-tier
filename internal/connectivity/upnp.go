package connectivity

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/huin/goupnp"
	"github.com/huin/goupnp/dcps/internetgateway2"
	"github.com/huin/goupnp/soap"
)

// The pinned goupnp v1.3.0 IGD1/IGD2 clients own SOAP encoding/decoding.
// https://github.com/huin/goupnp/tree/v1.3.0
// Device fetch is local to this operation, not goupnp.HTTPClientDefault: every
// URL is pinned to one explicit gateway and every response has a hard bound.
const maxUPnPResponse = 128 << 10

type gatewayTransport struct {
	base     *http.Transport
	gateway  netip.AddrPort
	scheme   string
	requests int
}

func (t *gatewayTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if !validDeviceURL(request.URL, t.gateway) || request.URL.Scheme != t.scheme {
		return nil, ErrInvalid
	}
	t.requests++
	if t.requests > 8 {
		return nil, ErrBudget
	}
	response, err := t.base.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.ContentLength > maxUPnPResponse {
		return nil, ErrBudget
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxUPnPResponse+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxUPnPResponse {
		return nil, ErrBudget
	}
	response.Body = io.NopCloser(bytes.NewReader(body))
	response.ContentLength = int64(len(body))
	return response, nil
}

type igdClient interface {
	GetSpecificPortMappingEntryCtx(context.Context, string, uint16, string) (uint16, string, bool, string, uint32, error)
	AddPortMappingCtx(context.Context, string, uint16, string, uint16, string, bool, string, uint32) error
	DeletePortMappingCtx(context.Context, string, uint16, string) error
	GetExternalIPAddressCtx(context.Context) (string, error)
}

func upnpClient(ctx context.Context, p Profile) (igdClient, func(), error) {
	location, err := url.Parse(p.DeviceURL)
	if err != nil || !validDeviceURL(location, p.Gateway) {
		return nil, nil, ErrInvalid
	}
	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IP(p.Source.Address.AsSlice()), Zone: p.Source.Address.Zone()}, Timeout: MaxOperationTime}
	transport := &http.Transport{Proxy: nil, DialContext: dialer.DialContext, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10, ResponseHeaderTimeout: MaxOperationTime, TLSHandshakeTimeout: MaxOperationTime}
	client := http.Client{Transport: &gatewayTransport{base: transport, gateway: p.Gateway, scheme: location.Scheme}, Timeout: MaxOperationTime, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrInvalid }}
	closeTransport := transport.CloseIdleConnections
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, location.String(), nil)
	if err != nil {
		closeTransport()
		return nil, nil, ErrInvalid
	}
	response, err := client.Do(request)
	if err != nil {
		closeTransport()
		return nil, nil, ErrMalformed
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		closeTransport()
		return nil, nil, ErrMalformed
	}
	var root goupnp.RootDevice
	decoder := xml.NewDecoder(response.Body)
	decoder.DefaultSpace = goupnp.DeviceXMLNamespace
	if decoder.Decode(&root) != nil || decoder.Decode(new(any)) != io.EOF {
		closeTransport()
		return nil, nil, ErrMalformed
	}
	base := location
	if root.URLBaseStr != "" {
		base, err = url.Parse(root.URLBaseStr)
		if err != nil || !validDeviceURL(base, p.Gateway) || base.Scheme != location.Scheme {
			closeTransport()
			return nil, nil, ErrInvalid
		}
	}
	root.SetURLBase(base)
	clients2, err := internetgateway2.NewWANIPConnection2ClientsFromRootDevice(&root, location)
	if err == nil && len(clients2) > 0 {
		if len(clients2) != 1 || !clients2[0].Service.ControlURL.Ok || !validDeviceURL(&clients2[0].SOAPClient.EndpointURL, p.Gateway) {
			closeTransport()
			return nil, nil, ErrConflict
		}
		clients2[0].SOAPClient.HTTPClient = client
		return clients2[0], closeTransport, nil
	}
	clients1, err := internetgateway2.NewWANIPConnection1ClientsFromRootDevice(&root, location)
	if err != nil || len(clients1) == 0 {
		closeTransport()
		return nil, nil, &UnsupportedError{Capability: "upnp_wan_ip_connection"}
	}
	if len(clients1) != 1 || !clients1[0].Service.ControlURL.Ok || !validDeviceURL(&clients1[0].SOAPClient.EndpointURL, p.Gateway) {
		closeTransport()
		return nil, nil, ErrConflict
	}
	clients1[0].SOAPClient.HTTPClient = client
	return clients1[0], closeTransport, nil
}

func upnpCode(err error) int {
	var fault *soap.SOAPFaultError
	if errors.As(err, &fault) {
		return fault.Detail.UPnPError.Errorcode
	}
	return 0
}
func upnpError(err error) error {
	code := upnpCode(err)
	if code == 0 {
		return ErrMalformed
	}
	if code == 401 || code == 725 {
		return &UnsupportedError{Capability: "upnp_finite_mapping_lease"}
	}
	return &ProtocolError{Protocol: string(UPnP), Code: uint16(code)}
}

func performUPnP(ctx context.Context, request mappingRequest, ownership string, renew bool) (mappingResponse, bool, error) {
	client, closeClient, err := upnpClient(ctx, request.Profile)
	if err != nil {
		return mappingResponse{}, false, err
	}
	defer closeClient()
	port := request.Profile.ExternalPort
	if request.External.IsValid() {
		port = request.External.Port()
	}
	protocol := strings.ToUpper(string(request.Profile.Transport))
	description := "xtier/" + ownership
	check := func() (uint32, error) {
		internal, address, enabled, owner, duration, err := client.GetSpecificPortMappingEntryCtx(ctx, "", port, protocol)
		if err != nil {
			return 0, err
		}
		ip, parseErr := netip.ParseAddr(address)
		if parseErr != nil || internal != request.Profile.Internal.Port() || ip != request.Profile.Internal.Addr() || owner != description || !enabled {
			return 0, ErrConflict
		}
		return duration, nil
	}
	_, err = check()
	if err != nil && upnpCode(err) != 714 {
		if errors.Is(err, ErrConflict) {
			return mappingResponse{}, false, err
		}
		return mappingResponse{}, false, upnpError(err)
	}
	if request.Lifetime == 0 {
		if upnpCode(err) == 714 {
			return mappingResponse{External: request.External}, false, nil
		}
		if err := client.DeletePortMappingCtx(ctx, "", port, protocol); err != nil {
			return mappingResponse{}, true, upnpError(err)
		}
		if _, err := check(); upnpCode(err) != 714 {
			return mappingResponse{}, true, ErrUncertain
		}
		return mappingResponse{External: request.External}, true, nil
	}
	if renew && upnpCode(err) == 714 {
		return mappingResponse{}, false, ErrStale
	}
	// For initial create an existing mapping must already match this private
	// journal ownership token. Another application's mapping is never replaced.
	external, err := client.GetExternalIPAddressCtx(ctx)
	if err != nil {
		return mappingResponse{}, false, upnpError(err)
	}
	ip, err := netip.ParseAddr(external)
	if err != nil || !validIP(ip) || !ip.Is4() {
		return mappingResponse{}, false, ErrMalformed
	}
	if request.External.IsValid() && request.External.Addr() != ip {
		return mappingResponse{}, false, ErrStale
	}
	if err := client.AddPortMappingCtx(ctx, "", port, protocol, request.Profile.Internal.Port(), request.Profile.Internal.Addr().String(), true, description, request.Lifetime); err != nil {
		return mappingResponse{}, true, upnpError(err)
	}
	lifetime, err := check()
	if err != nil {
		return mappingResponse{}, true, ErrUncertain
	}
	confirmedExternal, err := client.GetExternalIPAddressCtx(ctx)
	if err != nil || confirmedExternal != ip.String() {
		return mappingResponse{}, true, ErrUncertain
	}
	response := mappingResponse{External: netip.AddrPortFrom(ip, port), Lifetime: lifetime}
	if lifetime == 0 || lifetime > MaxLeaseSeconds {
		return response, true, &UnsupportedError{Capability: "upnp_finite_mapping_lease"}
	}
	return response, true, nil
}
