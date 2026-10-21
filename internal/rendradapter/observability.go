package rendradapter

import (
	"encoding/hex"
	"sort"
	"time"

	"github.com/FrankoonG/rendr"
)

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
}
type ObservedFlow struct {
	ID              string         `json:"id"`
	Direction       string         `json:"direction"`
	State           string         `json:"state"`
	PeerRuntime     string         `json:"peer_runtime"`
	StatsAvailable  bool           `json:"stats_available"`
	MigrationCount  *uint64        `json:"migration_count,omitempty"`
	DuplicateFrames *uint64        `json:"duplicate_frames,omitempty"`
	CreatedAt       time.Time      `json:"created_at,omitempty"`
	RootAckedBytes  *uint64        `json:"root_acked_application_bytes,omitempty"`
	Paths           []ObservedPath `json:"paths"`
}

func (r *Runtime) observe(direction string, c interface{ FlowID() [16]byte }) func() {
	id := c.FlowID()
	key := direction + ":" + hex.EncodeToString(id[:])
	r.observedMu.Lock()
	if r.observed == nil {
		r.observed = map[string]any{}
	}
	r.observed[key] = c
	r.observedMu.Unlock()
	return func() { r.observedMu.Lock(); delete(r.observed, key); r.observedMu.Unlock() }
}
func (r *Runtime) Flows() []ObservedFlow {
	if r == nil {
		return nil
	}
	r.observedMu.Lock()
	refs := make(map[string]any, len(r.observed))
	for k, v := range r.observed {
		refs[k] = v
	}
	r.observedMu.Unlock()
	out := []ObservedFlow{}
	for key, value := range refs {
		reporter, ok := value.(rendr.StatusReporter)
		if !ok {
			continue
		}
		status := reporter.Status()
		direction := "client"
		if len(key) > 9 && key[:9] == "accepted:" {
			direction = "accepted"
		}
		view := ObservedFlow{ID: hex.EncodeToString(status.FlowID[:]), Direction: direction, State: status.State, PeerRuntime: hex.EncodeToString(status.Peer.InstanceID[:]), Paths: []ObservedPath{}}
		effective := map[uint32]bool{}
		for _, id := range status.EffectivePaths {
			effective[id] = true
		}
		stats := map[uint32]rendr.PathInfo{}
		if observer, ok := value.(rendr.ConnectionObserver); ok {
			v := observer.Stats()
			view.StatsAvailable = true
			view.CreatedAt = v.CreatedAt
			view.MigrationCount = &v.MigrationCount
			view.DuplicateFrames = &v.RecvDups
			if v.RootDelivery.Attributable {
				view.RootAckedBytes = &v.RootDelivery.AckedBytes
			}
			for _, path := range v.Paths {
				stats[path.ID] = path
			}
		}
		for _, path := range status.Paths {
			v := ObservedPath{ID: path.ID, Name: path.Name, State: string(path.State), Effective: effective[path.ID]}
			if metrics, ok := stats[path.ID]; ok {
				v.ReadFrames = &metrics.Reads
				v.WriteFrames = &metrics.Writes
				v.DataWrites = &metrics.DataWrites
				v.ControlWrites = &metrics.ControlWrites
				if !metrics.Quality.At.IsZero() {
					rtt, jitter := int64(metrics.Quality.RTT), int64(metrics.Quality.Jitter)
					v.RTTNS = &rtt
					v.JitterNS = &jitter
					v.LossPerThousand = &metrics.Quality.LossPP
					v.MeasuredAt = metrics.Quality.At
				}
			}
			view.Paths = append(view.Paths, v)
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
