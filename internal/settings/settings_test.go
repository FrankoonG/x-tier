package settings

import "testing"

func TestDefaultsValidate(t *testing.T) {
	if err := Validate(Config{}); err != nil {
		t.Fatalf("defaults should validate: %v", err)
	}
	got := ApplyDefaults(Config{})
	if got.MaxPathHops != DefaultMaxPathHops {
		t.Fatalf("max path hops = %d", got.MaxPathHops)
	}
}

func TestHardLimitRejectsOutOfRange(t *testing.T) {
	cfg := Defaults()
	cfg.MaxPathHops = HardMaxPathHops + 1
	if err := Validate(cfg); err == nil {
		t.Fatal("expected max path hops error")
	}
}
