package realm

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

func TestDecisionJSONUsesDisplayTier(t *testing.T) {
	for _, test := range []struct {
		name     string
		decision Decision
		want     string
	}{
		{
			name:     "same realm reads member",
			decision: Decision{Tier: TierFullControl, SameRealm: true, Reasons: []Reason{{Code: ReasonSameRealm}}},
			want:     `{"tier":"member","reasons":[{"code":"same_realm"}]}`,
		},
		{
			name:     "descendant reads full_control",
			decision: Decision{Tier: TierFullControl},
			want:     `{"tier":"full_control"}`,
		},
		{
			name:     "via_forward carries the first hop",
			decision: Decision{Tier: TierViaForward, FirstHopRealm: "realm-c"},
			want:     `{"tier":"via_forward","first_hop_realm":"realm-c"}`,
		},
		{
			name:     "visible",
			decision: Decision{Tier: TierVisible, Reasons: []Reason{{Code: ReasonNoLineage}}},
			want:     `{"tier":"visible","reasons":[{"code":"no_lineage"}]}`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			out, err := json.Marshal(test.decision)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			if string(out) != test.want {
				t.Fatalf("Marshal = %s, want %s", out, test.want)
			}
			var back Decision
			if err := json.Unmarshal(out, &back); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			if !reflect.DeepEqual(back, test.decision) {
				t.Fatalf("round trip = %+v, want %+v", back, test.decision)
			}
		})
	}
}

func TestDecisionJSONRefusesUnlistedTiers(t *testing.T) {
	for name, decision := range map[string]Decision{
		"invisible":            {Tier: TierInvisible, Reasons: []Reason{{Code: ReasonNotInView}}},
		"zero":                 {},
		"unknown":              {Tier: "admin"},
		"member without fc":    {Tier: TierDirectForward, SameRealm: true},
		"invalid tree verdict": {Tier: TierInvisible, Reasons: []Reason{{Code: ReasonInvalidTree}}},
	} {
		if out, err := json.Marshal(decision); !errors.Is(err, ErrUnlistedDecision) {
			t.Errorf("Marshal(%s) = %s, %v; want ErrUnlistedDecision", name, out, err)
		}
	}
	for _, wire := range []string{`{"tier":"invisible"}`, `{"tier":""}`, `{"tier":"owner"}`, `{}`} {
		var decision Decision
		if err := json.Unmarshal([]byte(wire), &decision); !errors.Is(err, ErrUnlistedDecision) {
			t.Errorf("Unmarshal(%s) = %v; want ErrUnlistedDecision", wire, err)
		}
	}
}
