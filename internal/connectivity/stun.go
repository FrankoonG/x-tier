package connectivity

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"hash/crc32"
	"net"
	"net/netip"
	"time"
)

// Wire format: RFC 8489 sections 5, 6.3, 14.1, 14.2, and 14.7.
// https://www.rfc-editor.org/rfc/rfc8489.html
const stunCookie uint32 = 0x2112a442

type TransactionID [12]byte

func NewBindingRequest() ([]byte, TransactionID, error) {
	var tx TransactionID
	if _, err := rand.Read(tx[:]); err != nil {
		return nil, tx, err
	}
	request := make([]byte, 20)
	binary.BigEndian.PutUint16(request, 0x0001)
	binary.BigEndian.PutUint32(request[4:], stunCookie)
	copy(request[8:], tx[:])
	return request, tx, nil
}

func ParseBindingResponse(raw []byte, tx TransactionID, ipv6 bool) (netip.AddrPort, error) {
	if len(raw) < 20 || len(raw) > MaxDatagram {
		return netip.AddrPort{}, ErrMalformed
	}
	if !bytes.Equal(raw[8:20], tx[:]) {
		return netip.AddrPort{}, ErrMismatch
	}
	typeCode := binary.BigEndian.Uint16(raw)
	if binary.BigEndian.Uint32(raw[4:8]) != stunCookie || typeCode != 0x0101 && typeCode != 0x0111 || int(binary.BigEndian.Uint16(raw[2:4])) != len(raw)-20 || (len(raw)-20)%4 != 0 {
		return netip.AddrPort{}, ErrMalformed
	}
	var mapped, xorMapped netip.AddrPort
	var responseError error
	for offset := 20; offset < len(raw); {
		if offset+4 > len(raw) {
			return netip.AddrPort{}, ErrMalformed
		}
		kind, size := binary.BigEndian.Uint16(raw[offset:]), int(binary.BigEndian.Uint16(raw[offset+2:]))
		end := offset + 4 + size
		next := end + (4-size%4)%4
		if end > len(raw) || next > len(raw) {
			return netip.AddrPort{}, ErrMalformed
		}
		body := raw[offset+4 : end]
		switch kind {
		case 0x0001, 0x0020:
			address, err := decodeSTUNAddress(body, kind == 0x0020, tx)
			if err != nil {
				return netip.AddrPort{}, err
			}
			if kind == 0x0020 {
				if xorMapped.IsValid() && xorMapped != address {
					return netip.AddrPort{}, ErrMalformed
				}
				xorMapped = address
			} else {
				if mapped.IsValid() && mapped != address {
					return netip.AddrPort{}, ErrMalformed
				}
				mapped = address
			}
		case 0x0009:
			if len(body) < 4 || body[2]&7 < 3 || body[2]&7 > 6 || body[3] > 99 {
				return netip.AddrPort{}, ErrMalformed
			}
			responseError = &ProtocolError{Protocol: "stun", Code: uint16(body[2]&7)*100 + uint16(body[3])}
		case 0x8028:
			if len(body) != 4 || next != len(raw) || binary.BigEndian.Uint32(body) != (crc32.ChecksumIEEE(raw[:offset])^0x5354554e) {
				return netip.AddrPort{}, ErrMalformed
			}
		case 0x8022: // SOFTWARE is diagnostic only.
		default:
			if kind < 0x8000 {
				return netip.AddrPort{}, &UnsupportedError{Capability: "stun_required_attribute"}
			}
		}
		offset = next
	}
	if typeCode == 0x0111 {
		if responseError == nil {
			return netip.AddrPort{}, ErrMalformed
		}
		return netip.AddrPort{}, responseError
	}
	if responseError != nil {
		return netip.AddrPort{}, ErrMalformed
	}
	if xorMapped.IsValid() {
		mapped = xorMapped
	}
	if !validEndpoint(mapped) {
		return netip.AddrPort{}, ErrMalformed
	}
	if mapped.Addr().Is6() != ipv6 {
		return netip.AddrPort{}, &UnsupportedError{Capability: "stun_mapped_family_translation"}
	}
	return mapped, nil
}

func decodeSTUNAddress(body []byte, xor bool, tx TransactionID) (netip.AddrPort, error) {
	if len(body) < 4 {
		return netip.AddrPort{}, ErrMalformed
	}
	size := 4
	if body[1] == 2 {
		size = 16
	} else if body[1] != 1 {
		return netip.AddrPort{}, &UnsupportedError{Capability: "stun_address_family"}
	}
	if len(body) != size+4 {
		return netip.AddrPort{}, ErrMalformed
	}
	port := binary.BigEndian.Uint16(body[2:4])
	address := append([]byte(nil), body[4:]...)
	if xor {
		port ^= uint16(stunCookie >> 16)
		var mask [16]byte
		binary.BigEndian.PutUint32(mask[:], stunCookie)
		copy(mask[4:], tx[:])
		for i := range address {
			address[i] ^= mask[i]
		}
	}
	ip, ok := netip.AddrFromSlice(address)
	if !ok || !validIP(ip) || port == 0 {
		return netip.AddrPort{}, ErrMalformed
	}
	return netip.AddrPortFrom(ip, port), nil
}

// Probe observes the exact caller-owned socket; closing/replacing that socket
// invalidates the result. This unauthenticated helper fact is not a NAT type,
// peer reachability claim, or permission to publish a candidate.
func Probe(ctx context.Context, conn net.PacketConn, helper netip.AddrPort, source Selection) (Observation, error) {
	if ctx == nil || conn == nil || !validEndpoint(helper) || source.InterfaceIndex <= 0 || source.Generation == "" {
		return Observation{}, ErrInvalid
	}
	local, err := endpoint(conn.LocalAddr())
	if err != nil || local.Addr() != source.Address || helper.Addr().Is4() != local.Addr().Is4() {
		return Observation{}, ErrInvalid
	}
	if err := ValidateSelection(ctx, source); err != nil {
		return Observation{}, err
	}
	request, tx, err := NewBindingRequest()
	if err != nil {
		return Observation{}, err
	}
	var mapped netip.AddrPort
	_, err = transact(ctx, conn, helper, request, 500*time.Millisecond, func(raw []byte) (bool, error) {
		if len(raw) < 20 || !bytes.Equal(raw[8:20], tx[:]) {
			return false, nil
		}
		var err error
		mapped, err = ParseBindingResponse(raw, tx, local.Addr().Is6())
		return true, err
	})
	if err != nil {
		return Observation{}, err
	}
	if err := ValidateSelection(ctx, source); err != nil {
		return Observation{}, err
	}
	now := time.Now().UTC()
	return Observation{Source: source, Local: local, Observer: helper, Mapped: mapped, ObservedAt: now, ValidUntil: now.Add(30 * time.Second)}, nil
}
