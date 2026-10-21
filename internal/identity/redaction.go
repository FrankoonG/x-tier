package identity

import "errors"

// Unexported key fields are still visible to fmt's default struct formatter.
// Public is the sole ordinary presentation/serialization view of an Identity.
func (Identity) String() string   { return "[REDACTED Identity]" }
func (Identity) GoString() string { return "identity.Identity{[REDACTED]}" }
func (Identity) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identity: private identity cannot be marshaled; use Public")
}
