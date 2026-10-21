package connectivity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Inventory reads local OS state only. It does not send discovery traffic.
// ifindex may be recycled by the OS; callers must also pin address/generation.
func Inventory(ctx context.Context) (InventoryView, error) {
	if ctx == nil || ctx.Err() != nil {
		return InventoryView{}, ErrInvalid
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return InventoryView{}, err
	}
	view := InventoryView{ObservedAt: time.Now().UTC(), Sources: []Source{}}
	for _, iface := range interfaces {
		if err := ctx.Err(); err != nil {
			return InventoryView{}, err
		}
		addresses, err := iface.Addrs()
		if err != nil {
			return InventoryView{}, err
		}
		for _, raw := range addresses {
			prefix, err := netip.ParsePrefix(raw.String())
			if err != nil {
				continue
			}
			addr := prefix.Addr().Unmap()
			if !addr.IsValid() {
				continue
			}
			if addr.Is6() && addr.IsLinkLocalUnicast() {
				addr = addr.WithZone(iface.Name)
			}
			source := Source{InterfaceIndex: iface.Index, InterfaceName: iface.Name, Address: addr, PrefixBits: prefix.Bits(), MTU: iface.MTU, Up: iface.Flags&net.FlagUp != 0}
			source.Key = hashText(strconv.Itoa(iface.Index) + "/" + addr.String())
			source.ExcludedReason = excludedReason(iface, addr)
			source.DefaultCandidate = source.ExcludedReason == ""
			identity, _ := json.Marshal(struct {
				Source   Source
				Flags    uint
				Hardware string
			}{source, uint(iface.Flags), iface.HardwareAddr.String()})
			source.Generation = hashText(string(identity))
			view.Sources = append(view.Sources, source)
		}
	}
	sort.Slice(view.Sources, func(i, j int) bool {
		a, b := view.Sources[i], view.Sources[j]
		if a.InterfaceIndex != b.InterfaceIndex {
			return a.InterfaceIndex < b.InterfaceIndex
		}
		return a.Address.Compare(b.Address) < 0
	})
	raw, _ := json.Marshal(view.Sources)
	view.Generation = hashText(string(raw))
	return view, nil
}

func excludedReason(iface net.Interface, address netip.Addr) string {
	if iface.Flags&net.FlagUp == 0 {
		return "interface_down"
	}
	if iface.Flags&net.FlagLoopback != 0 || address.IsLoopback() {
		return "loopback"
	}
	if !address.IsValid() || address.IsUnspecified() || address.IsMulticast() || address.IsLinkLocalUnicast() {
		return "non_publishable_address"
	}
	name := strings.ToLower(iface.Name)
	for _, marker := range []string{"docker", "veth", "hyper-v", "hyperv", "vethernet", "wsl", "virtualbox", "vmware", "tailscale", "zerotier", "wireguard", "xtier", "x-tier", "utun", "tun", "tap", "br-", "virbr", "cni", "flannel", "calico", "kube"} {
		if strings.Contains(name, marker) {
			return "virtual_or_overlay"
		}
	}
	if iface.Flags&net.FlagPointToPoint != 0 {
		return "point_to_point"
	}
	return ""
}
func hashText(v string) string { sum := sha256.Sum256([]byte(v)); return hex.EncodeToString(sum[:]) }

func SelectSource(view InventoryView, index int, address netip.Addr, allowExcluded bool) (Selection, error) {
	var found *Source
	for i := range view.Sources {
		source := &view.Sources[i]
		if source.Address != address || index != 0 && source.InterfaceIndex != index {
			continue
		}
		if found != nil {
			return Selection{}, ErrConflict
		}
		found = source
	}
	if found == nil || !found.Up || !found.DefaultCandidate && !allowExcluded {
		return Selection{}, ErrInvalid
	}
	return Selection{InterfaceIndex: found.InterfaceIndex, Address: found.Address, Generation: found.Generation}, nil
}

func ValidateSelection(ctx context.Context, selection Selection) error {
	view, err := Inventory(ctx)
	if err != nil {
		return err
	}
	selected, err := SelectSource(view, selection.InterfaceIndex, selection.Address, true)
	if err != nil || selected != selection {
		return ErrStale
	}
	return nil
}
