package daemon

import (
	"context"
	"errors"
	"io"
	"sort"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/userruntime"
	"github.com/FrankoonG/x-tier/internal/vpn"
)

type vpnPlane interface {
	UserManager() *userruntime.Manager
	AttachVPN(context.Context, vpn.Session, vpn.PacketDevice) (io.Closer, error)
}

func (d *Daemon) stopVPN(ctx context.Context) error {
	d.vpnMu.Lock()
	defer d.vpnMu.Unlock()
	var result error
	for id, service := range d.vpnServices {
		err := service.Close(ctx)
		result = errors.Join(result, err)
		if err == nil {
			delete(d.vpnServices, id)
		}
	}
	return result
}
func (d *Daemon) startVPN(ctx context.Context, cfg configstore.Config) error {
	d.vpnMu.Lock()
	defer d.vpnMu.Unlock()
	if d.vpnServices == nil {
		d.vpnServices = map[string]vpn.Service{}
	}
	d.vpnFailures = map[string]string{}
	var result error
	plane, available := d.plane.(vpnPlane)
	for id, service := range cfg.VPN {
		if !service.Enabled || service.Protocol == "wireguard" || service.Protocol == "tun" {
			continue
		}
		if _, exists := d.vpnServices[id]; exists {
			result = errors.Join(result, vpn.ErrLifecycle)
			continue
		}
		if !available {
			d.vpnFailures[id] = "dataplane_unavailable"
			result = errors.Join(result, vpn.ErrUnsupported)
			continue
		}
		options := d.vpnOptions
		options.Users = plane.UserManager()
		options.Attach = plane.AttachVPN
		options.Certificate = func(ctx context.Context, id string) ([]byte, []byte, error) {
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			return d.stateStore.LoadCertificate(id)
		}
		started, err := vpn.Start(d.ctx, cfg, id, options)
		if err != nil {
			d.vpnFailures[id] = "service_start_failed"
			result = errors.Join(result, err)
			continue
		}
		d.vpnServices[id] = started
	}
	return result
}
func (d *Daemon) VPNStatus(ctx context.Context, id string) (any, error) {
	if d == nil || ctx == nil || ctx.Err() != nil {
		return nil, vpn.ErrClosed
	}
	cfg, err := d.loadConfig()
	if err != nil {
		return nil, err
	}
	service, ok := cfg.VPN[id]
	if !ok {
		return nil, vpn.ErrConfiguration
	}
	if service.Protocol == "wireguard" || service.Protocol == "tun" {
		state := "disabled"
		if service.Enabled {
			state = "unavailable"
		}
		if in, _, found := configstore.FindInbound(cfg.NodeInbound, id); found && service.Enabled {
			tag := configstore.InboundRuntimeTag(in)
			for _, listener := range d.plane.Status().Listeners {
				if listener.Tag == tag {
					state = listener.State
				}
			}
		}
		flows := []userruntime.SessionView{}
		if plane, ok := d.plane.(interface {
			UserSessions(string) []userruntime.SessionView
		}); ok {
			for _, flow := range plane.UserSessions("") {
				if flow.InboundID == id {
					flows = append(flows, flow)
				}
			}
		}
		return map[string]any{"id": id, "protocol": service.Protocol, "state": state, "application_flows": flows, "tunnel_count_observed": false}, nil
	}
	d.vpnMu.Lock()
	defer d.vpnMu.Unlock()
	if active := d.vpnServices[id]; active != nil {
		return active.Status(), nil
	}
	state := "disabled"
	if service.Enabled {
		state = "unavailable"
	}
	return vpn.Status{ID: id, Protocol: service.Protocol, State: state, Failure: d.vpnFailures[id], Sessions: []vpn.Session{}}, nil
}
func (d *Daemon) VPNCapabilities(ctx context.Context, id string) (any, error) {
	cfg, err := d.loadConfig()
	if err != nil {
		return nil, err
	}
	service, ok := cfg.VPN[id]
	if !ok {
		return nil, vpn.ErrConfiguration
	}
	if service.Protocol == "wireguard" {
		return map[string]any{"protocol": "wireguard", "identity": "device_cryptokey_routing", "ipv4": true, "ipv6": true, "application_networks": []string{"tcp", "udp"}}, nil
	}
	if service.Protocol == "tun" {
		return map[string]any{"protocol": "tun", "identity": "administrator_dedicated_device", "application_networks": []string{"tcp", "udp"}, "requires_exclusive_native_device": true}, nil
	}
	return vpn.Detect(ctx, service.Protocol, d.vpnOptions), nil
}
func (d *Daemon) vpnStatusList() []vpn.Status {
	d.vpnMu.Lock()
	defer d.vpnMu.Unlock()
	list := []vpn.Status{}
	for _, s := range d.vpnServices {
		list = append(list, s.Status())
	}
	for id, reason := range d.vpnFailures {
		list = append(list, vpn.Status{ID: id, State: "failed", Failure: reason, Sessions: []vpn.Session{}})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	return list
}
