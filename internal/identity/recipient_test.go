package identity

import (
	"bytes"
	"errors"
	"testing"
)

func TestRecipientKEMSeedIsSeparatedFromTheSigningSeed(t *testing.T) {
	seed := fixedSeed(t, 0x41)
	kem, err := RecipientKEMSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	other, err := RecipientKEMSeed(fixedSeed(t, 0x42))
	if err != nil {
		t.Fatal(err)
	}
	if len(kem) != RecipientKEMSize || bytes.Equal(kem, other) || bytes.Equal(kem, seed.Bytes()) {
		t.Fatal("recipient key seed is not a separate per-seed derivation")
	}
	if _, err := RecipientKEMSeed(NodeSeed{}); !errors.Is(err, ErrInvalidNodeSeed) {
		t.Fatalf("zero seed: %v", err)
	}
}

func fixedSeed(t *testing.T, fill byte) NodeSeed {
	t.Helper()
	seed, err := NewNodeSeed(bytes.Repeat([]byte{fill}, SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return seed
}
