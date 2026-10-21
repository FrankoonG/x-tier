package geoassets

import (
	"context"
	"net/netip"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// Record caps sized for the published datasets with headroom: v2fly's
// geoip.dat carries about 1.4M CIDRs across 253 codes, 253k of them under US.
// MaxBlobBytes already bounds the bytes; these bound decoded allocations.
const maxEntries = 16384
const maxRecordsPerEntry = 1 << 19
const maxTotalRecords = 1 << 22

func ValidName(name string) bool {
	if len(name) < 5 || len(name) > 64 || !strings.HasSuffix(name, ".dat") || strings.Contains(name, "..") {
		return false
	}
	for i, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || i > 0 && (c == '_' || c == '-' || c == '.')) {
			return false
		}
	}
	return true
}
func validCode(code string) bool {
	if code == "" || len(code) > 128 {
		return false
	}
	for _, c := range code {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '!') {
			return false
		}
	}
	return true
}

// Validate checks the pinned public GeoIPList/GeoSiteList protobuf shape. The
// streaming outer scan bounds repeated allocations before decoding each entry.
func Validate(ctx context.Context, kind string, data []byte) (int, error) {
	if ctx == nil || kind != "geoip" && kind != "geosite" || len(data) == 0 || len(data) > MaxBlobBytes {
		return 0, ErrInvalid
	}
	entries, total := 0, 0
	seen := map[string]bool{}
	for raw := data; len(raw) > 0; {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		num, typ, n := protowire.ConsumeTag(raw)
		if n < 0 || num != 1 || typ != protowire.BytesType {
			return 0, ErrInvalid
		}
		raw = raw[n:]
		row, n := protowire.ConsumeBytes(raw)
		if n < 0 {
			return 0, ErrInvalid
		}
		raw = raw[n:]
		code, count, err := scanEntry(row, kind)
		if err != nil {
			return 0, err
		}
		entries++
		total += count
		if entries > maxEntries || total > maxTotalRecords {
			return 0, ErrLimit
		}
		key := strings.ToUpper(code)
		if !validCode(code) || seen[key] {
			return 0, ErrInvalid
		}
		seen[key] = true
		if kind == "geoip" {
			var entry geodata.GeoIP
			if (proto.UnmarshalOptions{RecursionLimit: 16}).Unmarshal(row, &entry) != nil || len(entry.ProtoReflect().GetUnknown()) != 0 {
				return 0, ErrInvalid
			}
			for _, cidr := range entry.Cidr {
				if err := ctx.Err(); err != nil {
					return 0, err
				}
				if cidr == nil || len(cidr.ProtoReflect().GetUnknown()) != 0 {
					return 0, ErrInvalid
				}
				ip, ok := netip.AddrFromSlice(cidr.Ip)
				if !ok || ip.Is4In6() || cidr.Prefix > uint32(ip.BitLen()) {
					return 0, ErrInvalid
				}
			}
		} else {
			var entry geodata.GeoSite
			if (proto.UnmarshalOptions{RecursionLimit: 16}).Unmarshal(row, &entry) != nil || len(entry.ProtoReflect().GetUnknown()) != 0 {
				return 0, ErrInvalid
			}
			for _, domain := range entry.Domain {
				if err := ctx.Err(); err != nil {
					return 0, err
				}
				if domain == nil || len(domain.ProtoReflect().GetUnknown()) != 0 || len(domain.Value) == 0 || len(domain.Value) > 2048 || !utf8.ValidString(domain.Value) || len(domain.Attribute) > 128 {
					return 0, ErrInvalid
				}
				switch domain.Type {
				case geodata.Domain_Substr, geodata.Domain_Domain, geodata.Domain_Full:
				case geodata.Domain_Regex:
					if _, err := regexp.Compile(domain.Value); err != nil {
						return 0, ErrInvalid
					}
				default:
					return 0, ErrInvalid
				}
				for _, attr := range domain.Attribute {
					if attr == nil || len(attr.Key) == 0 || len(attr.Key) > 128 || !utf8.ValidString(attr.Key) || len(attr.ProtoReflect().GetUnknown()) != 0 {
						return 0, ErrInvalid
					}
				}
			}
		}
	}
	if entries == 0 {
		return 0, ErrInvalid
	}
	return entries, nil
}
func scanEntry(raw []byte, kind string) (string, int, error) {
	code := ""
	count := 0
	codeSeen, reverseSeen := false, false
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return "", 0, ErrInvalid
		}
		raw = raw[n:]
		switch num {
		case 1:
			if typ != protowire.BytesType || codeSeen {
				return "", 0, ErrInvalid
			}
			value, n := protowire.ConsumeString(raw)
			if n < 0 {
				return "", 0, ErrInvalid
			}
			raw = raw[n:]
			code, codeSeen = value, true
		case 2:
			if typ != protowire.BytesType {
				return "", 0, ErrInvalid
			}
			record, n := protowire.ConsumeBytes(raw)
			if n < 0 {
				return "", 0, ErrInvalid
			}
			if kind == "geosite" && !boundedDomainRecord(record) {
				return "", 0, ErrLimit
			}
			raw = raw[n:]
			count++
			if count > maxRecordsPerEntry {
				return "", 0, ErrLimit
			}
		case 3:
			if kind != "geoip" || typ != protowire.VarintType || reverseSeen {
				return "", 0, ErrInvalid
			}
			value, n := protowire.ConsumeVarint(raw)
			if n < 0 || value > 1 {
				return "", 0, ErrInvalid
			}
			raw = raw[n:]
			reverseSeen = true
		default:
			return "", 0, ErrInvalid
		}
	}
	if !codeSeen || count == 0 {
		return "", 0, ErrInvalid
	}
	return code, count, nil
}

// Bound repeated attributes before proto.Unmarshal allocates each Domain.
func boundedDomainRecord(raw []byte) bool {
	attributes := 0
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return false
		}
		raw = raw[n:]
		if num < 1 || num > 3 {
			return false
		}
		if num == 3 {
			attributes++
			if attributes > 128 || typ != protowire.BytesType {
				return false
			}
		}
		n = protowire.ConsumeFieldValue(num, typ, raw)
		if n < 0 {
			return false
		}
		raw = raw[n:]
	}
	return true
}
