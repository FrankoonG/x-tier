package identity

import (
	"errors"
	"fmt"
	"io"
)

// Unexported key fields are still visible to fmt's default struct formatter.
// Public is the sole ordinary presentation/serialization view of an Identity.
func (Identity) String() string   { return "[REDACTED Identity]" }
func (Identity) GoString() string { return "identity.Identity{[REDACTED]}" }
func (Identity) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identity: private identity cannot be marshaled; use Public")
}

// Format makes every verb print only the redaction marker. String alone is
// not enough: fmt consults it only for %v, %s, %q, %x and %X, so %d, %o or
// %b would otherwise walk the struct and print the key bytes.
func (i Identity) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, i.String()) }

// Format makes every verb print only the redaction marker; see
// Identity.Format for why String alone is not enough.
func (s NodeSeed) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, s.String()) }
