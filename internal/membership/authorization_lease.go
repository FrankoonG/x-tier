package membership

import (
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
)

// AuthorizeUntil intersects the current governance decision with another
// verified evidence lease, such as a temporary first-contact trust binding.
// It never turns a denial/unknown into permission or widens a signed grant.
// The narrowed capability commitment binds its additional absolute deadline.
func AuthorizeUntil(state State, request Request, now, validUntil time.Time) (Authorization, Decision) {
	base, decision := Authorize(state, request, now)
	if !base.Valid() {
		return base, decision
	}
	if !validStamp(validUntil) || !validUntil.After(now) {
		decision.State = Denied
		decision.Reason = Expired
		decision.ValidUntil = time.Time{}
		decision.CapabilityDigest = ""
		decision.MaxSessionLifetime = 0
		return Authorization{}, decision
	}
	validUntil = validUntil.UTC()
	if !validUntil.Before(decision.ValidUntil) {
		return base, decision
	}
	original := decision.CapabilityDigest
	decision.ValidUntil = validUntil
	decision.MaxSessionLifetime = min(decision.MaxSessionLifetime, validUntil.Sub(now))
	decision.CapabilityDigest, _ = commitment("xtier/membership/authorization-lease/v1", struct {
		Original   addressbook.Digest `json:"original_capability_digest"`
		ValidUntil string             `json:"valid_until"`
	}{original, validUntil.Format(time.RFC3339Nano)})
	captured := decision
	captured.Grants = append([]GrantRef(nil), decision.Grants...)
	return Authorization{decision: captured, subject: request.Subject, action: request.Action, initialized: true}, decision
}
