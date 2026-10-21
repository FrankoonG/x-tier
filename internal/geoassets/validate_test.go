package geoassets

import (
	"context"
	"errors"
	"testing"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

func ipBytes(t *testing.T, cidrs int) []byte {
	t.Helper()
	entry := &geodata.GeoIP{Code: "US", Cidr: make([]*geodata.CIDR, cidrs)}
	for i := range entry.Cidr {
		entry.Cidr[i] = &geodata.CIDR{Ip: []byte{10, byte(i >> 16), byte(i >> 8), byte(i)}, Prefix: 32}
	}
	raw, err := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{entry}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The published v2fly geoip.dat holds about 253k CIDRs under US alone; a cap
// below that refuses the standard file outright.
func TestValidateAcceptsPublishedDatasetScaleAndBoundsEntries(t *testing.T) {
	if n, err := Validate(context.Background(), "geoip", ipBytes(t, 300_000)); err != nil || n != 1 {
		t.Fatalf("published-scale entry: n=%d err=%v", n, err)
	}
	if _, err := Validate(context.Background(), "geoip", ipBytes(t, maxRecordsPerEntry+1)); !errors.Is(err, ErrLimit) {
		t.Fatalf("oversized entry: %v", err)
	}
}
