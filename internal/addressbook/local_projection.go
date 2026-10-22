package addressbook

// ProjectLocalStreams copies already accepted in-process heads into another
// local state of the same realm. It never verifies or accepts received bytes,
// changes a record lease or grants current authority. Integrations use it
// only to reorganize their own snapshots. A destination stream that already
// exists must hold the identical head; projection never chooses between
// conflicting heads or moves a watermark.
func ProjectLocalStreams(destination, source State, streams []Digest, limits Limits) (State, error) {
	if !limits.valid() || destination.realm != source.realm || source.records == nil || destination.records == nil {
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
			if existing.digest != record.digest || existing.envelope.Header != record.envelope.Header {
				return State{}, ErrStale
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
	if snapshotBound(next) > limits.MaxSnapshotBytes || len(next.records) > limits.MaxStreams {
		return State{}, ErrLimit
	}
	return next, nil
}
