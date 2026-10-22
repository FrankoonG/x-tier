package route

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"strings"
)

type NodeID string

func (id NodeID) String() string {
	return string(id)
}

type EndpointKind string

const (
	EndpointRendrStream EndpointKind = "rendr_stream"
	EndpointRendrPacket EndpointKind = "rendr_packet"
	EndpointEgress      EndpointKind = "egress"
)

type SessionKind string

const (
	SessionKindStream SessionKind = "stream"
	SessionKindPacket SessionKind = "packet"
)

func (k EndpointKind) SessionKind() (SessionKind, bool) {
	switch k {
	case EndpointRendrStream, EndpointEgress:
		return SessionKindStream, true
	case EndpointRendrPacket:
		return SessionKindPacket, true
	default:
		return "", false
	}
}

type Strategy string

const (
	StrategySelector Strategy = "selector"
	StrategyRace     Strategy = "race"
	StrategyBond     Strategy = "bond"
)

type Node struct {
	ID            NodeID `json:"id"`
	DisplayName   string `json:"display_name,omitempty"`
	RendrCapable  bool   `json:"rendr_capable"`
	InstanceID    string `json:"runtime_instance_id,omitempty"`
	Disabled      bool   `json:"disabled,omitempty"`
	DisabledCause string `json:"disabled_cause,omitempty"`
}

// Edge is one hop a node can dial: From reaches To.
type Edge struct {
	From          NodeID `json:"from"`
	To            NodeID `json:"to"`
	Enabled       bool   `json:"enabled"`
	DisabledCause string `json:"disabled_cause,omitempty"`
}

type Topology struct {
	Local NodeID          `json:"local"`
	Nodes map[NodeID]Node `json:"nodes"`
	Edges []Edge          `json:"edges"`
}

func (t *Topology) AddNode(n Node) {
	if t.Nodes == nil {
		t.Nodes = map[NodeID]Node{}
	}
	t.Nodes[n.ID] = n
}

func (t *Topology) AddEdge(e Edge) {
	t.Edges = append(t.Edges, e)
}

func (t Topology) Node(id NodeID) (Node, bool) {
	n, ok := t.Nodes[id]
	return n, ok
}

func (t Topology) Edge(from, to NodeID) (Edge, bool) {
	for _, e := range t.Edges {
		if e.From == from && e.To == to {
			return e, true
		}
	}
	return Edge{}, false
}


type RouteIntent struct {
	Paths        []string     `json:"paths"`
	Strategy     Strategy     `json:"strategy"`
	EndpointKind EndpointKind `json:"endpoint_kind"`
	PrimaryPath  string       `json:"primary_path,omitempty"`
}

type ResolvedPath struct {
	ID                         string       `json:"id"`
	Expression                 string       `json:"expression"`
	Hops                       []NodeID     `json:"hops"`
	FinalPeer                  NodeID       `json:"final_peer"`
	RendrTerminal              NodeID       `json:"rendr_terminal"`
	ExpectedTerminalInstanceID string       `json:"expected_terminal_runtime_instance_id,omitempty"`
	EndpointKind               EndpointKind `json:"endpoint_kind"`
	SessionKind                SessionKind  `json:"session_kind"`
	DisabledReason             string       `json:"disabled_reason,omitempty"`
	Edges                      []Edge       `json:"edges"`
}

func (p ResolvedPath) Name() string {
	if p.ID != "" {
		return p.ID
	}
	return PathID(p.Expression)
}

func PathID(expr string) string {
	parts := splitPath(expr)
	if len(parts) == 0 {
		return ""
	}
	// Bind the parsed hop sequence rather than replacing separators: B/C and
	// the distinct node B-C must never name the same compiled leaf. A descriptor
	// still separately binds its origin, terminal, authorization and generation.
	hash := sha256.New()
	_, _ = hash.Write([]byte("xtier/logical-path-id/v1\x00"))
	var length [8]byte
	for _, part := range parts {
		binary.BigEndian.PutUint64(length[:], uint64(len(part)))
		_, _ = hash.Write(length[:])
		_, _ = hash.Write([]byte(part))
	}
	return "p1-" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(hash.Sum(nil)))
}

type TargetKind string

const (
	TargetPath     TargetKind = "path"
	TargetSelector TargetKind = "selector"
	TargetRace     TargetKind = "race"
	TargetBond     TargetKind = "bond"
)

// RouteLeafDescriptor is the immutable end-to-end lane handed to a runtime
// adapter. LogicalPath retains the complete hop and edge realization.
type RouteLeafDescriptor struct {
	ID                        string       `json:"id"`
	Generation                uint64       `json:"generation"`
	LogicalPathID             string       `json:"logical_path_id"`
	LogicalPath               ResolvedPath `json:"logical_path"`
	TerminalNodeID            NodeID       `json:"terminal_node_id"`
	ExpectedRuntimeInstanceID string       `json:"expected_runtime_instance_id,omitempty"`
	SessionKind               SessionKind  `json:"session_kind"`
	AuthPolicyRevision        uint64       `json:"auth_policy_revision,omitempty"`
}

func (d RouteLeafDescriptor) Name() string {
	return d.LogicalPath.Name()
}

type TargetSummary struct {
	Name       string               `json:"name"`
	Kind       TargetKind           `json:"kind"`
	Children   []TargetSummary      `json:"children,omitempty"`
	Descriptor *RouteLeafDescriptor `json:"descriptor,omitempty"`
}

type CompiledRoute struct {
	Intent        RouteIntent           `json:"intent"`
	ResolvedPaths []ResolvedPath        `json:"resolved_paths"`
	Leaves        []RouteLeafDescriptor `json:"leaves"`
	SessionKind   SessionKind           `json:"session_kind"`
	Target        TargetSummary         `json:"target"`
}
