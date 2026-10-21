package dataplane

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/vpn"
	"github.com/FrankoonG/x-tier/internal/vpnbridge"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
	"github.com/FrankoonG/x-tier/internal/xraytun"
	"github.com/FrankoonG/x-tier/internal/xraywg"
	"github.com/xtls/xray-core/core"
)

func (p *Plane) replaceVPNInbounds(ctx context.Context, configs []*core.InboundHandlerConfig, compiled *xrayconfig.Compiled) error {
	p.buildingVPN.Store(compiled.VPNConfig)
	defer p.buildingVPN.Store(nil)
	return p.xray.ReplaceInbounds(ctx, configs, nativeInboundOptions(compiled, configs))
}
func (p *Plane) vpnInboundContext(ctx context.Context, logicalTag string) context.Context {
	cfg := p.buildingVPN.Load()
	if cfg == nil {
		return ctx
	}
	var id string
	for _, in := range cfg.NodeInbound {
		if configstore.InboundRuntimeTag(in) == logicalTag {
			id = configstore.EffectiveInboundID(in)
			break
		}
	}
	service, ok := cfg.VPN[id]
	if !ok {
		return ctx
	}
	if service.Protocol == "tun" {
		return xraytun.WithDeviceAttacher(ctx, func(ctx context.Context, info xraytun.DeviceInfo, device xraytun.PacketDevice) (io.Closer, error) {
			if !service.Enabled || len(service.Users) != 1 {
				return nil, vpn.ErrDenied
			}
			u := cfg.Users[service.Users[0].UserID]
			if !configstore.UserEligible(u, "tun", time.Now()) {
				return nil, vpn.ErrDenied
			}
			prefixes := []netip.Prefix{}
			for _, raw := range service.Users[0].Addresses {
				p, err := netip.ParsePrefix(raw)
				if err != nil {
					return nil, err
				}
				prefixes = append(prefixes, p)
			}
			if len(prefixes) == 0 {
				return nil, vpn.ErrDenied
			}
			digest, err := configstore.ContentDigest(*cfg)
			if err != nil {
				return nil, err
			}
			ctx = context.WithValue(ctx, vpnPolicyKey{}, digest)
			session := vpn.Session{ID: info.Tag, ServiceID: id, UserID: u.ID, Protocol: "tun", Interface: info.Name, InterfaceIndex: info.Index, Address: prefixes[0], StartedAt: time.Now().UTC()}
			return vpnbridge.New(ctx, session, device, vpnbridge.Options{DialStream: p.dialVPNStream, DialPacket: p.dialVPNPacket, SourcePrefixes: prefixes, MaxFlows: 1024})
		})
	}
	if service.Protocol != "wireguard" {
		return ctx
	}
	return xraywg.WithDeviceObserver(ctx, func(ctx context.Context, _ string, peers []xraywg.AuthenticatedPeer) (xraywg.FlowAuthorizer, io.Closer, error) {
		inventory := make([]vpn.WireGuardPeer, len(peers))
		for i, peer := range peers {
			inventory[i] = vpn.WireGuardPeer{PublicKey: peer.PublicKey, AllowedIPs: peer.AllowedIPs}
		}
		bound, err := vpn.NewNativeBinding(ctx, *cfg, id, inventory, p.userManager)
		if err != nil {
			return nil, nil, err
		}
		authorize := func(ctx context.Context, source netip.Addr) (string, error) {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if active := p.routes.Load(); active == nil || active.userPolicies == nil {
				return "", errors.New("VPN user generation unavailable")
			}
			userID, err := bound.Resolve(source)
			if err != nil {
				return "", err
			}
			return configstore.ManagedUserPrincipal(cfg.Users[userID], "wireguard"), nil
		}
		return authorize, bound, nil
	})
}
