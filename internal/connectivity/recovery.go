package connectivity

import "time"

// RecoveryLeases returns only unresolved journal tuples at the supplied time.
// It is pure: no owner generation changes, traffic, storage writes, or nonce
// export. Only an acknowledged lifetime can remove a tuple from this view.
func RecoveryLeases(data []byte, at time.Time) ([]Lease, error) {
	if at.IsZero() {
		return nil, ErrInvalid
	}
	document, err := decodeJournal(data)
	if err != nil {
		return nil, err
	}
	leases := make([]Lease, 0, len(document.Records))
	for _, record := range document.Records {
		if record.LifetimeKnown && !at.Before(record.Lease.GatewayExpiresAt) {
			continue
		}
		leases = append(leases, record.Lease)
	}
	return leases, nil
}
