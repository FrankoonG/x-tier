package connectivity

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"time"
)

// PCP: RFC 6887 sections 7, 8.5, 11.1, 11.3 and 15.
// NAT-PMP: RFC 6886 sections 3.2 through 3.7. It has no transaction ID.
// https://www.rfc-editor.org/rfc/rfc6887.html
// https://www.rfc-editor.org/rfc/rfc6886.html
type mappingRequest struct {
	Profile  Profile
	Nonce    [12]byte
	External netip.AddrPort
	Lifetime uint32
}
type mappingResponse struct {
	External netip.AddrPort
	Lifetime uint32
	Epoch    uint32
}

func protocolNumber(t Transport) byte {
	if t == TCP {
		return 6
	}
	return 17
}
func natpmpOpcode(t Transport) byte {
	if t == TCP {
		return 2
	}
	return 1
}

func encodePCPMap(request mappingRequest) []byte {
	raw := make([]byte, 60)
	raw[0], raw[1] = 2, 1
	binary.BigEndian.PutUint32(raw[4:8], request.Lifetime)
	local := request.Profile.Internal.Addr().As16()
	copy(raw[8:24], local[:])
	copy(raw[24:36], request.Nonce[:])
	raw[36] = protocolNumber(request.Profile.Transport)
	binary.BigEndian.PutUint16(raw[40:42], request.Profile.Internal.Port())
	port := request.Profile.ExternalPort
	if request.External.IsValid() {
		port = request.External.Port()
		address := request.External.Addr().As16()
		copy(raw[44:60], address[:])
	} else if request.Profile.Internal.Addr().Is4() {
		raw[54], raw[55] = 0xff, 0xff
	}
	binary.BigEndian.PutUint16(raw[42:44], port)
	return raw
}

func parsePCPMap(raw []byte, request mappingRequest) (mappingResponse, error) {
	if len(raw) < 24 || len(raw) > MaxDatagram || len(raw)%4 != 0 {
		return mappingResponse{}, ErrMalformed
	}
	if raw[0] != 2 || raw[1] != 0x81 {
		return mappingResponse{}, ErrMismatch
	}
	if raw[3] != 0 {
		if raw[3] == 1 || raw[3] == 4 || raw[3] == 5 || raw[3] == 9 {
			return mappingResponse{}, &UnsupportedError{Capability: "pcp_server_result"}
		}
		return mappingResponse{}, &ProtocolError{Protocol: string(PCP), Code: uint16(raw[3])}
	}
	if len(raw) < 60 {
		return mappingResponse{}, ErrMalformed
	}
	if !bytes.Equal(raw[24:36], request.Nonce[:]) || raw[36] != protocolNumber(request.Profile.Transport) || binary.BigEndian.Uint16(raw[40:42]) != request.Profile.Internal.Port() {
		return mappingResponse{}, ErrMismatch
	}
	for offset := 60; offset < len(raw); {
		if offset+4 > len(raw) {
			return mappingResponse{}, ErrMalformed
		}
		size := int(binary.BigEndian.Uint16(raw[offset+2 : offset+4]))
		next := offset + 4 + size + (4-size%4)%4
		if next > len(raw) {
			return mappingResponse{}, ErrMalformed
		}
		if raw[offset] < 128 {
			return mappingResponse{}, &UnsupportedError{Capability: "pcp_required_option"}
		}
		offset = next
	}
	var address [16]byte
	copy(address[:], raw[44:60])
	ip := netip.AddrFrom16(address).Unmap()
	response := mappingResponse{External: netip.AddrPortFrom(ip, binary.BigEndian.Uint16(raw[42:44])), Lifetime: binary.BigEndian.Uint32(raw[4:8]), Epoch: binary.BigEndian.Uint32(raw[8:12])}
	if request.Lifetime == 0 {
		if response.Lifetime != 0 {
			return mappingResponse{}, ErrMalformed
		}
		return response, nil
	}
	if !validEndpoint(response.External) || response.Lifetime == 0 {
		return mappingResponse{}, ErrMalformed
	}
	if response.External.Addr().Is4() != request.Profile.Internal.Addr().Is4() {
		return mappingResponse{}, &UnsupportedError{Capability: "pcp_address_family_translation"}
	}
	return response, nil
}

func encodeNATPMPMap(request mappingRequest) []byte {
	raw := make([]byte, 12)
	raw[1] = natpmpOpcode(request.Profile.Transport)
	binary.BigEndian.PutUint16(raw[4:6], request.Profile.Internal.Port())
	port := request.Profile.ExternalPort
	if request.External.IsValid() {
		port = request.External.Port()
	}
	if request.Lifetime == 0 {
		port = 0
	}
	binary.BigEndian.PutUint16(raw[6:8], port)
	binary.BigEndian.PutUint32(raw[8:12], request.Lifetime)
	return raw
}

func parseNATPMPMap(raw []byte, request mappingRequest, externalIP netip.Addr) (mappingResponse, error) {
	if len(raw) != 16 {
		return mappingResponse{}, ErrMalformed
	}
	if raw[0] != 0 || raw[1] != 0x80|natpmpOpcode(request.Profile.Transport) || binary.BigEndian.Uint16(raw[8:10]) != request.Profile.Internal.Port() {
		return mappingResponse{}, ErrMismatch
	}
	if err := natpmpResult(binary.BigEndian.Uint16(raw[2:4])); err != nil {
		return mappingResponse{}, err
	}
	port := binary.BigEndian.Uint16(raw[10:12])
	lifetime := binary.BigEndian.Uint32(raw[12:16])
	if request.Lifetime == 0 {
		if lifetime != 0 || port != 0 {
			return mappingResponse{}, ErrMismatch
		}
	} else if lifetime == 0 || port == 0 || !externalIP.Is4() || !validIP(externalIP) {
		return mappingResponse{}, ErrMalformed
	}
	return mappingResponse{External: netip.AddrPortFrom(externalIP, port), Lifetime: lifetime, Epoch: binary.BigEndian.Uint32(raw[4:8])}, nil
}

func natpmpResult(code uint16) error {
	if code == 0 {
		return nil
	}
	if code == 1 || code == 5 {
		return &UnsupportedError{Capability: "nat_pmp_server_result"}
	}
	return &ProtocolError{Protocol: string(NATPMP), Code: code}
}

func performMap(ctx context.Context, conn net.PacketConn, request mappingRequest) (mappingResponse, bool, error) {
	if ctx == nil || conn == nil {
		return mappingResponse{}, false, ErrInvalid
	}
	local, err := endpoint(conn.LocalAddr())
	if err != nil || local.Addr() != request.Profile.Internal.Addr() {
		return mappingResponse{}, false, ErrInvalid
	}
	operation, cancel := context.WithTimeout(ctx, MaxOperationTime)
	defer cancel()
	var response mappingResponse
	if request.Profile.Protocol == PCP {
		sent, err := transact(operation, conn, request.Profile.Gateway, encodePCPMap(request), time.Second, func(raw []byte) (bool, error) {
			var err error
			response, err = parsePCPMap(raw, request)
			return !errors.Is(err, ErrMismatch), err
		})
		return response, sent, err
	}
	if request.Profile.Protocol != NATPMP {
		return response, false, &UnsupportedError{Capability: string(request.Profile.Protocol)}
	}
	ip := request.External.Addr()
	var addressEpoch uint32
	if request.Lifetime != 0 {
		_, err = transact(operation, conn, request.Profile.Gateway, []byte{0, 0}, 250*time.Millisecond, func(raw []byte) (bool, error) {
			if len(raw) < 2 || raw[0] != 0 || raw[1] != 0x80 {
				return false, nil
			}
			if len(raw) != 12 {
				return true, ErrMalformed
			}
			if err := natpmpResult(binary.BigEndian.Uint16(raw[2:4])); err != nil {
				return true, err
			}
			var address [4]byte
			copy(address[:], raw[8:12])
			ip = netip.AddrFrom4(address)
			addressEpoch = binary.BigEndian.Uint32(raw[4:8])
			if !validIP(ip) {
				return true, ErrMalformed
			}
			return true, nil
		})
		if err != nil {
			return response, false, err
		}
	}
	sent, err := transact(operation, conn, request.Profile.Gateway, encodeNATPMPMap(request), 250*time.Millisecond, func(raw []byte) (bool, error) {
		var err error
		response, err = parseNATPMPMap(raw, request, ip)
		return !errors.Is(err, ErrMismatch), err
	})
	if err == nil && request.Lifetime != 0 && response.Epoch < addressEpoch {
		return response, sent, ErrStale
	}
	return response, sent, err
}

// epochRestarted follows the conservative clock tolerances in RFC 6887 8.5
// and RFC 6886 3.6. A restart invalidates evidence; it never auto-publishes it.
func epochRestarted(protocol MappingProtocol, previous, current uint32, elapsed time.Duration) bool {
	if elapsed < 0 {
		return true
	}
	seconds := int64(elapsed / time.Second)
	delta := int64(current) - int64(previous)
	if protocol == NATPMP {
		return delta+2 < seconds*7/8
	}
	if delta < -1 {
		return true
	}
	delta = max(delta, 0)
	return seconds+2 < delta-delta/16 || delta+2 < seconds-seconds/16
}
