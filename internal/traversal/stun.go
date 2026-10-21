package traversal

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"

	"github.com/pion/stun/v3"
)

// RFC 8445 sections 7.2/7.3/8 regular nomination and role repair; RFC 7675
// consent freshness. Pion owns wire codec, MESSAGE-INTEGRITY and FINGERPRINT.
// The optional ticket commitment is this bounded profile's session binding;
// this is not advertised as a complete general-purpose ICE implementation.
// https://www.rfc-editor.org/rfc/rfc8445.html
// https://www.rfc-editor.org/rfc/rfc7675.html
const ticketAttribute stun.AttrType = 0xc001

type checkMessage struct {
	message           *stun.Message
	role              Role
	tie               uint64
	nominate, consent bool
}

func NewTieBreaker() (uint64, error) {
	var raw [8]byte
	for {
		if _, err := rand.Read(raw[:]); err != nil {
			return 0, err
		}
		if value := binary.BigEndian.Uint64(raw[:]); value != 0 {
			return value, nil
		}
	}
}
func createCheck(request Request, role Role, nominate, consent bool) (*stun.Message, error) {
	commitment, _ := hex.DecodeString(TicketDigest(request.Ticket))
	setters := []stun.Setter{stun.TransactionID, stun.BindingRequest, stun.NewUsername(request.Remote.Credentials.UsernameFragment + ":" + request.Local.Credentials.UsernameFragment), stun.RawAttribute{Type: ticketAttribute, Value: commitment}}
	if !consent {
		priority := make([]byte, 4)
		binary.BigEndian.PutUint32(priority, request.Local.Candidates[0].Priority)
		tie := make([]byte, 8)
		binary.BigEndian.PutUint64(tie, request.TieBreaker)
		kind := stun.AttrICEControlled
		if role == Controlling {
			kind = stun.AttrICEControlling
		}
		setters = append(setters, stun.RawAttribute{Type: stun.AttrPriority, Value: priority}, stun.RawAttribute{Type: kind, Value: tie})
		if nominate {
			setters = append(setters, stun.RawAttribute{Type: stun.AttrUseCandidate})
		}
	}
	setters = append(setters, stun.NewShortTermIntegrity(request.Remote.Credentials.Password), stun.Fingerprint)
	return stun.Build(setters...)
}
func authenticatedMessage(raw []byte, password, ticket string) (*stun.Message, error) {
	if len(raw) < 20 || len(raw) > MaxControlDatagram || binary.BigEndian.Uint32(raw[4:8]) != 0x2112a442 || int(binary.BigEndian.Uint16(raw[2:4])) != len(raw)-20 {
		return nil, ErrIntegrity
	}
	message := new(stun.Message)
	if stun.Decode(raw, message) != nil {
		return nil, ErrIntegrity
	}
	seen := map[stun.AttrType]bool{}
	integrity := false
	fingerprint := false
	for _, attr := range message.Attributes {
		if seen[attr.Type] || fingerprint {
			return nil, ErrIntegrity
		}
		seen[attr.Type] = true
		if integrity && attr.Type != stun.AttrFingerprint {
			return nil, ErrIntegrity
		}
		switch attr.Type {
		case stun.AttrMessageIntegrity:
			if attr.Length != 20 {
				return nil, ErrIntegrity
			}
			integrity = true
		case stun.AttrFingerprint:
			if attr.Length != 4 || !integrity {
				return nil, ErrIntegrity
			}
			fingerprint = true
		case stun.AttrUsername, stun.AttrPriority, stun.AttrUseCandidate, stun.AttrICEControlled, stun.AttrICEControlling, stun.AttrXORMappedAddress, stun.AttrErrorCode, ticketAttribute:
		default:
			return nil, ErrUnsupported
		}
	}
	if !integrity || !fingerprint || stun.Fingerprint.Check(message) != nil || stun.NewShortTermIntegrity(password).Check(message) != nil {
		return nil, ErrIntegrity
	}
	commitment, err := message.Get(ticketAttribute)
	if err != nil || hex.EncodeToString(commitment) != ticket {
		return nil, ErrIntegrity
	}
	return message, nil
}
func parseCheck(raw []byte, request Request) (checkMessage, error) {
	m, err := authenticatedMessage(raw, request.Local.Credentials.Password, TicketDigest(request.Ticket))
	if err != nil {
		return checkMessage{}, err
	}
	if m.Type != stun.BindingRequest {
		return checkMessage{}, ErrInvalid
	}
	var username stun.Username
	if username.GetFrom(m) != nil || string(username) != request.Local.Credentials.UsernameFragment+":"+request.Remote.Credentials.UsernameFragment {
		return checkMessage{}, ErrIntegrity
	}
	_, hasPriority := m.Get(stun.AttrPriority)
	controlled, ce := m.Get(stun.AttrICEControlled)
	controlling, ge := m.Get(stun.AttrICEControlling)
	use, ue := m.Get(stun.AttrUseCandidate)
	check := checkMessage{message: m, nominate: ue == nil}
	if ce != nil && ge != nil && hasPriority != nil && ue != nil {
		check.consent = true
		return check, nil
	}
	priority, err := m.Get(stun.AttrPriority)
	if err != nil || len(priority) != 4 || binary.BigEndian.Uint32(priority) == 0 || ce == nil && ge == nil || ce != nil && ge != nil || ue == nil && len(use) != 0 {
		return checkMessage{}, ErrInvalid
	}
	roleValue := controlled
	check.role = Controlled
	if ge == nil {
		roleValue = controlling
		check.role = Controlling
	}
	if len(roleValue) != 8 || check.nominate && check.role != Controlling {
		return checkMessage{}, ErrInvalid
	}
	check.tie = binary.BigEndian.Uint64(roleValue)
	if check.tie == 0 {
		return checkMessage{}, ErrInvalid
	}
	return check, nil
}
func checkResponse(request Request, message *stun.Message, source netip.AddrPort, conflict bool) ([]byte, error) {
	commitment, _ := hex.DecodeString(TicketDigest(request.Ticket))
	kind := stun.BindingSuccess
	var body stun.Setter = stun.XORMappedAddress{IP: net.IP(source.Addr().AsSlice()), Port: int(source.Port())}
	if conflict {
		kind = stun.BindingError
		body = stun.CodeRoleConflict
	}
	response, err := stun.Build(stun.NewTransactionIDSetter(message.TransactionID), kind, body, stun.RawAttribute{Type: ticketAttribute, Value: commitment}, stun.NewShortTermIntegrity(request.Local.Credentials.Password), stun.Fingerprint)
	if err != nil {
		return nil, err
	}
	return response.Raw, nil
}
func repairRole(local, remote Role, localTie, remoteTie uint64) (Role, bool) {
	if local == Controlling && remote == Controlling {
		if localTie >= remoteTie {
			return local, true
		}
		return Controlled, false
	}
	if local == Controlled && remote == Controlled {
		if localTie >= remoteTie {
			return Controlling, false
		}
		return local, true
	}
	return local, false
}
