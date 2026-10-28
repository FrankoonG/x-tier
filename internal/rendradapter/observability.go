package rendradapter

import (
	"encoding/hex"
	"sort"
	"time"

	"github.com/FrankoonG/rendr/v2"
)

// ObservedPath is one carrier of a session as Rendr v2 reports it. Fields
// that Rendr v2 no longer measures (jitter, loss, per-frame read counters)
// stay absent rather than being synthesised.
type ObservedPath struct {
	ID              uint32    `json:"id"`
	Name            string    `json:"name"`
	State           string    `json:"state"`
	Effective       bool      `json:"effective"`
	RTTNS           *int64    `json:"rtt_ns,omitempty"`
	JitterNS        *int64    `json:"jitter_ns,omitempty"`
	LossPerThousand *uint16   `json:"loss_per_thousand,omitempty"`
	MeasuredAt      time.Time `json:"measured_at,omitempty"`
	ReadFrames      *uint64   `json:"read_frames,omitempty"`
	WriteFrames     *uint64   `json:"write_frames,omitempty"`
	DataWrites      *uint64   `json:"data_writes,omitempty"`
	ControlWrites   *uint64   `json:"control_writes,omitempty"`
	TxBytes         *uint64   `json:"tx_bytes,omitempty"`
	RxBytes         *uint64   `json:"rx_bytes,omitempty"`
	DeathCause      string    `json:"death_cause,omitempty"`
}
type ObservedFlow struct {
	ID              string    `json:"id"`
	Direction       string    `json:"direction"`
	State           string    `json:"state"`
	PeerRuntime     string    `json:"peer_runtime"`
	StatsAvailable  bool      `json:"stats_available"`
	MigrationCount  *uint64   `json:"migration_count,omitempty"`
	DuplicateFrames *uint64   `json:"duplicate_frames,omitempty"`
	DuplicateBytes  *uint64   `json:"duplicate_bytes,omitempty"`
	CreatedAt       time.Time `json:"created_at,omitempty"`
	RootAckedBytes  *uint64   `json:"root_acked_application_bytes,omitempty"`
	Mode            string    `json:"mode,omitempty"`
	Kind            string    `json:"kind,omitempty"`
	// Route and TerminalNode are, for a client flow dialled on a route, the
	// route's ID and the node it ends at as configured (16 §4.6: the flow
	// drawer opens the map at that node). An accepted flow has neither: the
	// inbound knows the realm and tier, not the node (10 §4.5).
	Route        string `json:"route,omitempty"`
	TerminalNode string `json:"terminal_node,omitempty"`
	// PacketsDroppedOversizeUpload and PacketsDroppedOversizeDownload are,
	// for a packet session, the datagrams above MaxPacketPayload dropped on
	// it (13 §9.6): a user's datagram where the session was dialled, a
	// destination's reply at the terminal. A stream flow has neither.
	PacketsDroppedOversizeUpload   *uint64        `json:"packets_dropped_oversize_upload,omitempty"`
	PacketsDroppedOversizeDownload *uint64        `json:"packets_dropped_oversize_download,omitempty"`
	Paths                          []ObservedPath `json:"paths"`
}

// flowLabel is what the dial knew of a client flow's route.
type flowLabel struct {
	route    string
	terminal string
}

// labelOf reads a dialled flow's route from its binding.
func labelOf(binding *CarrierBinding) flowLabel {
	if binding == nil {
		return flowLabel{}
	}
	return flowLabel{route: binding.Name, terminal: binding.Terminal}
}

type sessionStatusReporter interface {
	Status() rendr.SessionStatus
}

type observedSession struct {
	session any
	since   time.Time
	label   flowLabel
	drops   *packetDrops
}

func (r *Runtime) observe(direction string, c interface{ ID() rendr.SessionID }, labels ...flowLabel) func() {
	return r.observePacket(direction, c, nil, labels...)
}

// observePacket is observe for a packet session, with its drop counter.
func (r *Runtime) observePacket(direction string, c interface{ ID() rendr.SessionID }, drops *packetDrops, labels ...flowLabel) func() {
	id := c.ID()
	key := direction + ":" + hex.EncodeToString(id[:])
	r.observedMu.Lock()
	if r.observed == nil {
		r.observed = map[string]observedSession{}
	}
	value := observedSession{session: c, since: time.Now().UTC(), drops: drops}
	if len(labels) > 0 {
		value.label = labels[0]
	}
	r.observed[key] = value
	r.observedMu.Unlock()
	return func() { r.observedMu.Lock(); delete(r.observed, key); r.observedMu.Unlock() }
}

func (r *Runtime) acceptedFlowCount() int {
	r.observedMu.Lock()
	defer r.observedMu.Unlock()
	count := 0
	for key := range r.observed {
		if len(key) > 9 && key[:9] == "accepted:" {
			count++
		}
	}
	return count
}

func (r *Runtime) Flows() []ObservedFlow {
	if r == nil {
		return nil
	}
	r.observedMu.Lock()
	refs := make(map[string]observedSession, len(r.observed))
	for k, v := range r.observed {
		refs[k] = v
	}
	r.observedMu.Unlock()
	out := []ObservedFlow{}
	for key, value := range refs {
		reporter, ok := value.session.(sessionStatusReporter)
		if !ok {
			continue
		}
		status := reporter.Status()
		direction := "client"
		if len(key) > 9 && key[:9] == "accepted:" {
			direction = "accepted"
		}
		view := ObservedFlow{
			ID: hex.EncodeToString(status.ID[:]), Direction: direction, State: status.State.String(),
			PeerRuntime: hex.EncodeToString(status.PeerInstance[:]), StatsAvailable: true,
			CreatedAt: value.since, Mode: status.Mode.String(), Kind: status.Kind.String(), Paths: []ObservedPath{},
			Route: value.label.route, TerminalNode: value.label.terminal,
		}
		migrations := status.Migrations.Death + status.Migrations.Quality + status.Migrations.Explicit
		view.MigrationCount = &migrations
		if status.Packet != nil {
			duplicates := status.Packet.Duplicates
			view.DuplicateFrames = &duplicates
			if value.drops != nil {
				upload, download := value.drops.upload.Load(), value.drops.download.Load()
				view.PacketsDroppedOversizeUpload, view.PacketsDroppedOversizeDownload = &upload, &download
			}
		} else {
			duplicates, acked := status.DupBytes, status.AckedBytes
			view.DuplicateBytes = &duplicates
			view.RootAckedBytes = &acked
		}
		for _, carrier := range status.Carriers {
			tx, rx, frames := carrier.TxBytes, carrier.RxBytes, carrier.Frames
			path := ObservedPath{
				ID: uint32(carrier.ID), Name: carrier.Name, State: carrier.State.String(),
				Effective:   carrier.State == rendr.CarrierActive || carrier.State == rendr.CarrierMember,
				WriteFrames: &frames, TxBytes: &tx, RxBytes: &rx,
			}
			if carrier.SRTT > 0 {
				rtt := int64(carrier.SRTT)
				path.RTTNS = &rtt
			}
			if carrier.State == rendr.CarrierDead {
				path.DeathCause = carrier.DeathCause.String()
			}
			view.Paths = append(view.Paths, path)
		}
		out = append(out, view)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Direction != out[j].Direction {
			return out[i].Direction < out[j].Direction
		}
		return out[i].ID < out[j].ID
	})
	return out
}
