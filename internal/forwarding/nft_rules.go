package forwarding

import (
	"encoding/json"
	"strconv"
	"time"
)

// JSON schema is the upstream libnftables-json(5) schema distributed with
// nftables (table/chain/set/limit/quota, mangle, ct count and NAT statements).
// https://netfilter.org/projects/nftables/manpage.html
// https://manpages.debian.org/trixie/libnftables1/libnftables-json.5.en.html
// No operator-controlled strings are interpolated into shell or nft text.
type nftObject map[string]any

func nftPayload(protocol, field string) any {
	return nftObject{"payload": nftObject{"protocol": protocol, "field": field}}
}
func nftMeta(key string) any { return nftObject{"meta": nftObject{"key": key}} }
func nftCT(key string) any   { return nftObject{"ct": nftObject{"key": key}} }
func nftMatch(left any, op string, right any) any {
	return nftObject{"match": nftObject{"left": left, "op": op, "right": right}}
}
func nftSet(key, value any) any     { return nftObject{"mangle": nftObject{"key": key, "value": value}} }
func nftVerdict(verdict string) any { return nftObject{verdict: nil} }

// buildNFTInstall is the whole install as one JSON batch, table included,
// as Check validates it.
func buildNFTInstall(k KernelLease) ([]byte, error) { return buildNFTRules(k, true) }

// buildNFTBody is the install without creating the table, which Install
// creates first in the text syntax (it keeps the comment).
func buildNFTBody(k KernelLease) ([]byte, error) { return buildNFTRules(k, false) }

func buildNFTRules(k KernelLease, withTable bool) ([]byte, error) {
	if err := validateKernelLease(k); err != nil {
		return nil, err
	}
	ttl, err := kernelRemaining(k)
	if err != nil {
		return nil, err
	}
	s := k.Spec
	network := k.Family
	protocol := string(s.Protocol)
	ks := s.Kernel
	var commands []any
	add := func(kind string, properties nftObject) {
		properties["family"], properties["table"] = k.Family, k.Table
		commands = append(commands, nftObject{"add": nftObject{kind: properties}})
	}
	if withTable {
		commands = append(commands, nftObject{"create": nftObject{"table": nftObject{"family": k.Family, "name": k.Table, "comment": k.Ownership}}})
	}
	for _, chain := range []struct {
		name, kind, hook string
		priority         int
	}{{"raw", "filter", "prerouting", -310}, {"mark", "filter", "prerouting", -150}, {"forward", "filter", "forward", -10}, {"input", "filter", "input", -10}, {"dnat", "nat", "prerouting", -100}, {"snat", "nat", "postrouting", 100}} {
		add("chain", nftObject{"name": chain.name, "type": chain.kind, "hook": chain.hook, "prio": chain.priority, "policy": "accept"})
	}
	for _, name := range []string{"ingress", "reply", "budget"} {
		add("chain", nftObject{"name": name})
	}
	// Install inactive. Only the separately authorized activation/renewal adds
	// an element, so no packet forwards before the final Ready authorization.
	add("set", nftObject{"name": "active", "type": "mark", "flags": []string{"timeout"}, "timeout": ttl, "size": 1})
	states := []string{"unreplied", "replied"}
	if s.Protocol == TCP {
		states = []string{"close", "close_wait", "established", "fin_wait", "last_ack", "retrans", "syn_recv", "syn_sent", "time_wait", "unack"}
	}
	policy := nftObject{}
	for _, state := range states {
		policy[state] = uint64(s.Limits.IdleTimeout / time.Second)
	}
	add("ct timeout", nftObject{"name": "idle", "protocol": protocol, "l3proto": network, "policy": policy})
	add("quota", nftObject{"name": "bytes", "bytes": s.Limits.MaxBytes, "inv": true})
	add("limit", nftObject{"name": "pps", "rate": s.Limits.PacketRate, "per": "second", "burst": s.Limits.PacketRate, "unit": "packets", "inv": true})
	add("limit", nftObject{"name": "bandwidth", "rate": s.Limits.ByteRate, "per": "second", "burst": s.Limits.ByteRate, "unit": "bytes", "inv": true})
	add("limit", nftObject{"name": "opens", "rate": s.Limits.OpenRate, "per": "second", "burst": s.Limits.OpenRate, "unit": "packets", "inv": true})
	add("counter", nftObject{"name": "forwarded"})
	add("counter", nftObject{"name": "dropped"})
	rule := func(chain string, expr ...any) {
		add("rule", nftObject{"chain": chain, "expr": expr, "comment": k.Ownership})
	}
	drop := []any{nftObject{"counter": "dropped"}, nftVerdict("drop")}
	jump := func(chain string) any { return nftObject{"jump": nftObject{"target": chain}} }
	proto := nftMatch(nftMeta("l4proto"), "==", protocol)
	ingress := []any{nftMatch(nftPayload(network, "daddr"), "==", s.Listen.Addr().String()), proto, nftMatch(nftPayload(protocol, "dport"), "==", s.Listen.Port())}
	reply := []any{nftMatch(nftPayload(network, "saddr"), "==", s.Target.Addr().String()), nftMatch(nftPayload(network, "daddr"), "==", s.SourceIP.String()), proto, nftMatch(nftPayload(protocol, "sport"), "==", s.Target.Port()), nftMatch(nftPayload(protocol, "dport"), "==", nftObject{"range": []uint16{ks.EgressPorts.First, ks.EgressPorts.Last}})}
	rule("raw", append(append([]any{}, ingress...), jump("ingress"))...)
	rule("raw", append(append([]any{}, reply...), jump("reply"))...)
	for _, chain := range []string{"ingress", "reply"} {
		iface := ks.IngressInterface
		if chain == "reply" {
			iface = ks.EgressInterface
		}
		rule(chain, append([]any{nftMatch(nftMeta("iifname"), "!=", iface)}, drop...)...)
	}
	rule("ingress", append([]any{nftMatch(nftPayload(network, "saddr"), "!=", nftObject{"prefix": nftObject{"addr": s.Ingress.Prefix.Addr().String(), "len": s.Ingress.Prefix.Bits()}})}, drop...)...)
	if s.Ingress.SourcePort != 0 {
		rule("ingress", append([]any{nftMatch(nftPayload(protocol, "sport"), "!=", s.Ingress.SourcePort)}, drop...)...)
	}
	for _, chain := range []string{"ingress", "reply"} {
		if s.Protocol == UDP {
			rule(chain, append([]any{nftMatch(nftPayload("udp", "length"), ">", s.Limits.MaxDatagram+8)}, drop...)...)
		}
		// A jump is a verdict: nothing may follow it in the same rule. The
		// budget chain drops or returns; on return the next rule accepts.
		rule(chain, nftSet(nftMeta("mark"), ks.FlowMark), nftSet(nftCT("zone"), ks.ConntrackZone), jump("budget"))
		rule(chain, nftVerdict("accept"))
	}
	// Every packet, including replies and established conntrack traffic, must
	// pass active membership. Timeout keeps this closed after daemon death.
	rule("budget", append([]any{nftMatch(nftMeta("mark"), "!=", "@active")}, drop...)...)
	for _, limit := range []string{"pps", "bandwidth"} {
		rule("budget", append([]any{nftObject{"limit": limit}}, drop...)...)
	}
	rule("budget", append([]any{nftObject{"quota": "bytes"}}, drop...)...)
	rule("budget", nftObject{"counter": "forwarded"}, nftVerdict("return"))
	owned := []any{nftMatch(nftCT("zone"), "==", ks.ConntrackZone), nftMatch(nftMeta("mark"), "==", ks.FlowMark)}
	rule("mark", append(append([]any{}, owned...), nftSet(nftCT("mark"), ks.FlowMark), nftObject{"ct timeout": "idle"})...)
	forwardOwned := []any{nftMatch(nftCT("zone"), "==", ks.ConntrackZone), nftMatch(nftCT("mark"), "==", ks.FlowMark)}
	rule("input", append(append([]any{}, forwardOwned...), drop...)...)
	rule("forward", append(append([]any{}, forwardOwned...), append([]any{nftMatch(nftCT("direction"), "==", "original"), nftMatch(nftMeta("oifname"), "!=", ks.EgressInterface)}, drop...)...)...)
	rule("forward", append(append([]any{}, forwardOwned...), append([]any{nftMatch(nftCT("direction"), "==", "reply"), nftMatch(nftMeta("oifname"), "!=", ks.IngressInterface)}, drop...)...)...)
	rule("forward", append(append([]any{}, forwardOwned...), append([]any{nftMatch(nftCT("mark"), "!=", "@active")}, drop...)...)...)
	rule("forward", append(append([]any{}, forwardOwned...), append([]any{nftMatch(nftCT("state"), "==", "new"), nftObject{"limit": "opens"}}, drop...)...)...)
	rule("forward", append(append([]any{}, forwardOwned...), append([]any{nftObject{"ct count": nftObject{"val": s.Limits.MaxFlows, "inv": true}}}, drop...)...)...)
	rule("dnat", append(append(append([]any{}, owned...), ingress...), nftObject{"dnat": nftObject{"addr": s.Target.Addr().String(), "port": s.Target.Port()}})...)
	rule("snat", append(append([]any{}, forwardOwned...), nftMatch(nftMeta("oifname"), "==", ks.EgressInterface), nftMatch(nftPayload(network, "daddr"), "==", s.Target.Addr().String()), proto, nftMatch(nftPayload(protocol, "dport"), "==", s.Target.Port()), nftObject{"snat": nftObject{"addr": s.SourceIP.String(), "port": nftObject{"range": []uint16{ks.EgressPorts.First, ks.EgressPorts.Last}}}})...)
	return json.Marshal(nftObject{"nftables": commands})
}
func buildNFTRenew(k KernelLease) ([]byte, error) {
	ttl, err := kernelRemaining(k)
	if err != nil {
		return nil, err
	}
	return json.Marshal(nftObject{"nftables": []any{nftObject{"flush": nftObject{"set": nftObject{"family": k.Family, "table": k.Table, "name": "active"}}}, nftObject{"add": nftObject{"element": nftObject{"family": k.Family, "table": k.Table, "name": "active", "elem": []any{nftObject{"elem": nftObject{"val": k.Spec.Kernel.FlowMark, "timeout": ttl}}}}}}}})
}
func conntrackArguments(k KernelLease, operation string) []string {
	s := k.Spec
	family := "ipv4"
	if k.Family == "ip6" {
		family = "ipv6"
	}
	args := []string{operation, "--family", family, "--zone", strconv.Itoa(int(s.Kernel.ConntrackZone)), "--mark", strconv.FormatUint(uint64(s.Kernel.FlowMark), 10), "--proto", string(s.Protocol), "--orig-src", s.Ingress.Prefix.String(), "--orig-dst", s.Listen.Addr().String(), "--dport", portString(s.Listen.Port()), "--reply-src", s.Target.Addr().String(), "--reply-port-src", portString(s.Target.Port()), "--reply-dst", s.SourceIP.String()}
	if s.Ingress.SourcePort != 0 {
		args = append(args, "--sport", portString(s.Ingress.SourcePort))
	}
	return args
}

// legacyConntrackArguments selects the entries of a version 1 lease by its
// reserved zone and mark alone: the sweep has no live spec to name tuples.
func legacyConntrackArguments(t LegacyKernelTable, operation string) []string {
	family := "ipv4"
	if t.Family == "ip6" {
		family = "ipv6"
	}
	return []string{operation, "--family", family, "--zone", strconv.Itoa(int(t.ConntrackZone)), "--mark", strconv.FormatUint(uint64(t.FlowMark), 10), "--proto", string(t.Protocol)}
}
