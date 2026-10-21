package xraywg

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"

	upstream "github.com/xtls/xray-core/proxy/wireguard"
)

// AuthenticatedPeer is a detached copy of the exact cryptokey-routing entries
// installed in this one WireGuard device. PublicKey is canonical base64. The
// observer never receives server private keys or peer preshared keys.
type AuthenticatedPeer struct {
	PublicKey  string
	AllowedIPs []netip.Prefix
}

// FlowAuthorizer runs only on plaintext flows emitted by this device's private
// TUN, after WireGuard has checked cryptographic authentication and AllowedIPs.
// It returns the managed principal for the owning runtime's current user map.
// It must honor context cancellation; an empty principal rejects the flow.
type FlowAuthorizer func(context.Context, netip.Addr) (string, error)

// DeviceObserver binds a new immutable device to current managed policy before
// admission begins. A nil authorizer and nil closer explicitly leave an
// unmanaged device unchanged. Returning only one of these values is invalid.
// The closer is owned until the device stops; callbacks must not be reused by
// another device generation or installed on arbitrary packet ingress.
type DeviceObserver func(context.Context, string, []AuthenticatedPeer) (FlowAuthorizer, io.Closer, error)
type deviceObserverKey struct{}

func WithDeviceObserver(ctx context.Context, observer DeviceObserver) context.Context {
	return context.WithValue(ctx, deviceObserverKey{}, observer)
}

func installedPeers(config *upstream.DeviceConfig) ([]AuthenticatedPeer, error) {
	if config == nil {
		return nil, errors.New("managed WireGuard inventory invalid")
	}
	peers := make([]AuthenticatedPeer, 0, len(config.Peers))
	for _, peer := range config.Peers {
		if peer == nil {
			return nil, errors.New("managed WireGuard inventory invalid")
		}
		key, err := hex.DecodeString(peer.PublicKey)
		if err != nil || len(key) != 32 {
			return nil, errors.New("managed WireGuard inventory invalid")
		}
		entry := AuthenticatedPeer{PublicKey: base64.StdEncoding.EncodeToString(key)}
		for _, raw := range peer.AllowedIps {
			prefix, e := netip.ParsePrefix(raw)
			if e != nil {
				return nil, errors.New("managed WireGuard inventory invalid")
			}
			entry.AllowedIPs = append(entry.AllowedIPs, prefix.Masked())
		}
		peers = append(peers, entry)
	}
	return peers, nil
}
