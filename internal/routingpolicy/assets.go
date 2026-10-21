package routingpolicy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const MaxAssetBytes = 32 << 20
const maxAssetEntries = 16384
const maxExpandedEntries = 65536

// AssetProvider is supplied by the local application, never by a rule. The
// maximum is an allocation/read boundary; providers must honor ctx and maxBytes.
type AssetProvider interface {
	ReadAsset(context.Context, string, int) ([]byte, error)
}

type DirectoryAssets struct {
	mu   sync.RWMutex
	root *os.Root
}

// OpenAssetDirectory pins an operator-selected directory. Rules may select only
// .dat basenames within this root; traversal, drive paths and symlink escapes
// cannot authorize reading another host file.
func OpenAssetDirectory(directory string) (*DirectoryAssets, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, ErrAsset
	}
	return &DirectoryAssets{root: root}, nil
}
func (d *DirectoryAssets) Close() error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.root == nil {
		return nil
	}
	err := d.root.Close()
	d.root = nil
	return err
}
func validAssetName(name string) bool {
	if len(name) < 5 || len(name) > 128 || !strings.HasSuffix(name, ".dat") || strings.Contains(name, "..") {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}
func (d *DirectoryAssets) ReadAsset(ctx context.Context, name string, maxBytes int) ([]byte, error) {
	if d == nil || ctx == nil || ctx.Err() != nil || !validAssetName(name) || maxBytes < 1 || maxBytes > MaxAssetBytes {
		return nil, ErrAsset
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.root == nil {
		return nil, ErrClosed
	}
	f, err := d.root.Open(name)
	if err != nil {
		return nil, ErrAsset
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > int64(maxBytes) {
		return nil, ErrAsset
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil || len(raw) > maxBytes || ctx.Err() != nil {
		return nil, ErrAsset
	}
	return raw, nil
}

type assetSet struct {
	provider AssetProvider
	files    map[string][]byte
	hashes   map[string]string
	total    int
}

func (a *assetSet) read(ctx context.Context, name string) ([]byte, error) {
	if !validAssetName(name) || a.provider == nil {
		return nil, ErrAsset
	}
	if raw, ok := a.files[name]; ok {
		return raw, nil
	}
	if len(a.files) >= 8 {
		return nil, ErrLimit
	}
	raw, err := a.provider.ReadAsset(ctx, name, MaxAssetBytes)
	if err != nil || len(raw) == 0 || len(raw) > MaxAssetBytes || a.total+len(raw) > 2*MaxAssetBytes || ctx.Err() != nil {
		return nil, ErrAsset
	}
	raw = append([]byte(nil), raw...)
	a.files[name] = raw
	a.total += len(raw)
	sum := sha256.Sum256(raw)
	a.hashes[name] = hex.EncodeToString(sum[:])
	return raw, nil
}

// Select one public protobuf GeoIP/GeoSite entry without unmarshaling every
// country's domain/CIDR list. Duplicate selected codes and unknown wire fields
// are rejected so asset metadata cannot have two interpretations.
func selectedGeoEntry(raw []byte, want string) ([]byte, error) {
	var selected []byte
	count := 0
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		if n < 0 || num != 1 || typ != protowire.BytesType {
			return nil, ErrAsset
		}
		raw = raw[n:]
		entry, n := protowire.ConsumeBytes(raw)
		if n < 0 {
			return nil, ErrAsset
		}
		raw = raw[n:]
		count++
		if count > maxAssetEntries {
			return nil, ErrLimit
		}
		fields := entry
		code := ""
		codeSeen := false
		for len(fields) > 0 {
			num, typ, n := protowire.ConsumeTag(fields)
			if n < 0 {
				return nil, ErrAsset
			}
			fields = fields[n:]
			if num == 1 {
				if typ != protowire.BytesType || codeSeen {
					return nil, ErrAsset
				}
				value, m := protowire.ConsumeString(fields)
				if m < 0 {
					return nil, ErrAsset
				}
				code, codeSeen = value, true
				fields = fields[m:]
				continue
			}
			if num != 2 && num != 3 {
				return nil, ErrAsset
			}
			m := protowire.ConsumeFieldValue(num, typ, fields)
			if m < 0 {
				return nil, ErrAsset
			}
			fields = fields[m:]
		}
		if strings.EqualFold(code, want) {
			if selected != nil {
				return nil, ErrAsset
			}
			selected = entry
		}
	}
	if selected == nil {
		return nil, errors.Join(ErrAsset, errors.New("geodata tag is absent"))
	}
	return selected, nil
}

func geoReference(target, kind string) (name, code, attrs string, reverse bool, err error) {
	value := target
	if kind == "ip" && strings.HasPrefix(value, "!") {
		reverse = true
		value = value[1:]
	}
	if strings.HasPrefix(value, "geoip:") {
		if kind != "ip" {
			err = ErrRule
			return
		}
		name, code = "geoip.dat", strings.TrimPrefix(value, "geoip:")
	} else if strings.HasPrefix(value, "geosite:") {
		if kind != "domain" {
			err = ErrRule
			return
		}
		name, code = "geosite.dat", strings.TrimPrefix(value, "geosite:")
	} else if strings.HasPrefix(value, "ext:") {
		parts := strings.Split(value, ":")
		if len(parts) != 3 {
			err = ErrAsset
			return
		}
		name, code = parts[1], parts[2]
	} else {
		err = ErrRule
		return
	}
	if kind == "ip" && strings.HasPrefix(code, "!") {
		reverse = !reverse
		code = code[1:]
	}
	if kind == "domain" {
		code, attrs, _ = strings.Cut(code, "@")
	} else if strings.Contains(code, "@") {
		err = ErrRule
		return
	}
	if !validAssetName(name) || code == "" || len(code) > 128 || len(attrs) > 128 {
		err = ErrAsset
		return
	}
	for _, value := range []string{code, attrs} {
		for _, c := range value {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '!' || c == '-' || c == '_' || c == '@') {
				err = ErrAsset
				return
			}
		}
	}
	if strings.HasSuffix(target, "@") || strings.Contains(target, "@@") {
		err = ErrAsset
	}
	code = strings.ToUpper(code)
	attrs = strings.ToLower(attrs)
	return
}

func (a *assetSet) domains(ctx context.Context, target string) ([]*geodata.DomainRule, error) {
	name, code, attrs, _, err := geoReference(target, "domain")
	if err != nil {
		return nil, err
	}
	raw, err := a.read(ctx, name)
	if err != nil {
		return nil, err
	}
	entry, err := selectedGeoEntry(raw, code)
	if err != nil {
		return nil, err
	}
	var site geodata.GeoSite
	if (proto.UnmarshalOptions{RecursionLimit: 16}).Unmarshal(entry, &site) != nil || len(site.Domain) > maxExpandedEntries || len(site.ProtoReflect().GetUnknown()) != 0 {
		return nil, ErrAsset
	}
	filter := geodata.NewAllAttrsMatcher(attrs)
	out := make([]*geodata.DomainRule, 0, len(site.Domain))
	for _, domain := range site.Domain {
		if domain == nil || len(domain.Value) == 0 || len(domain.Value) > 2048 || len(domain.ProtoReflect().GetUnknown()) != 0 || len(domain.Attribute) > 128 {
			return nil, ErrAsset
		}
		for _, attr := range domain.Attribute {
			if attr == nil || len(attr.Key) == 0 || len(attr.Key) > 128 || len(attr.ProtoReflect().GetUnknown()) != 0 {
				return nil, ErrAsset
			}
		}
		if filter != nil && !filter.Match(domain) {
			continue
		}
		out = append(out, &geodata.DomainRule{Value: &geodata.DomainRule_Custom{Custom: proto.Clone(domain).(*geodata.Domain)}})
	}
	if len(out) == 0 {
		return nil, ErrAsset
	}
	return out, nil
}
func (a *assetSet) ips(ctx context.Context, target string) ([]*geodata.IPRule, error) {
	name, code, _, reverse, err := geoReference(target, "ip")
	if err != nil {
		return nil, err
	}
	raw, err := a.read(ctx, name)
	if err != nil {
		return nil, err
	}
	entry, err := selectedGeoEntry(raw, code)
	if err != nil {
		return nil, err
	}
	var geo geodata.GeoIP
	if (proto.UnmarshalOptions{RecursionLimit: 16}).Unmarshal(entry, &geo) != nil || len(geo.Cidr) == 0 || len(geo.Cidr) > maxExpandedEntries || len(geo.ProtoReflect().GetUnknown()) != 0 {
		return nil, ErrAsset
	}
	out := make([]*geodata.IPRule, 0, len(geo.Cidr))
	for _, cidr := range geo.Cidr {
		if cidr == nil || len(cidr.Ip) != 4 && len(cidr.Ip) != 16 || cidr.Prefix > uint32(len(cidr.Ip)*8) || len(cidr.ProtoReflect().GetUnknown()) != 0 {
			return nil, ErrAsset
		}
		out = append(out, &geodata.IPRule{Value: &geodata.IPRule_Custom{Custom: &geodata.CIDRRule{Cidr: proto.Clone(cidr).(*geodata.CIDR), ReverseMatch: reverse}}})
	}
	return out, nil
}
