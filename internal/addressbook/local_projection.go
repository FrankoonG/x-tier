package addressbook

import "bytes"

// ProjectLocalStreams copies already accepted in-process records and their fork
// evidence into another local state of the same book. It never verifies or
// accepts received bytes, changes a record lease, or grants current authority.
// Integrations use it only to reorganize their own separately fenced snapshots.
// Existing destination streams must match exactly; projection cannot overwrite
// a watermark, clear quarantine, or choose between conflicting histories.
func ProjectLocalStreams(destination, source State, streams []Digest, limits Limits) (State, error) {
	if !limits.valid() || destination.book != source.book || source.records == nil || destination.records == nil {
		return State{}, ErrSnapshot
	}
	next := destination.clone()
	changed := false
	seen := map[Digest]bool{}
	for _, stream := range streams {
		if seen[stream] {
			return State{}, ErrSchema
		}
		seen[stream] = true
		record, ok := source.records[stream]
		if !ok {
			return State{}, ErrSnapshot
		}
		if existing, ok := next.records[stream]; ok {
			if existing.head.digest != record.head.digest || existing.head.envelope.Header != record.head.envelope.Header {
				return State{}, ErrPredecessor
			}
			if existing.hasFork() {
				a, b, _ := destination.ForkEvidence(stream)
				c, d, ok := source.ForkEvidence(stream)
				if !ok || !bytes.Equal(a, c) || !bytes.Equal(b, d) {
					return State{}, ErrQuarantined
				}
			}
			if !existing.hasFork() && record.hasFork() {
				next.records[stream] = record
				changed = true
			}
			continue
		}
		next.records[stream] = record
		changed = true
	}
	if !changed {
		return destination, nil
	}
	base := max(destination.revision, source.revision)
	if base == ^uint64(0) {
		return State{}, ErrLimit
	}
	next.revision = base + 1
	if _, err := EncodeSnapshot(next, limits); err != nil {
		return State{}, err
	}
	return next, nil
}
