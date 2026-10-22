package realmkey

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

func encodeText(t *testing.T, token JoinToken) []byte {
	t.Helper()
	text, err := EncodeJoinToken(token)
	if err != nil {
		t.Fatal(err)
	}
	return text.Bytes()
}

// reencode builds token text around an arbitrary payload with a correct
// check, so the parser's payload rules are tested on their own.
func reencode(payload []byte) []byte {
	body := append(bytes.Clone(payload), tokenCheck(payload)...)
	return []byte(TokenPrefix + tokenEncoding.EncodeToString(body))
}

func decodePayload(t *testing.T, text []byte) []byte {
	t.Helper()
	body, err := tokenEncoding.DecodeString(strings.TrimPrefix(string(text), TokenPrefix))
	if err != nil {
		t.Fatal(err)
	}
	return body[:len(body)-tokenCheckSize]
}

func TestJoinTokenRoundTrip(t *testing.T) {
	token := katToken(t)
	token.RealmName = "研究室 <lab> & \"friends\""
	token.Seeds = append(token.Seeds,
		TokenSeed{NodeID: testNodeID("h2"), Inbound: SeedInbound{
			InboundID: "h2-in", Protocol: ProtocolHysteria2, Locators: []string{"198.51.100.9:443"},
			TLSCertSHA256: strings.Repeat("ab", 32),
		}},
		TokenSeed{NodeID: testNodeID("vmess"), Inbound: SeedInbound{
			InboundID: "vm", Protocol: ProtocolVMess, Locators: []string{"vm.example.org:1", "[::1]:65535"},
			Reality: &RealityPin{PublicKey: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), ServerName: "a.b"},
		}},
	)
	text := encodeText(t, token)
	if !bytes.HasPrefix(text, []byte(TokenPrefix)) || bytes.ToUpper(text)[0] != text[0] {
		t.Fatal("token text lacks the prefix")
	}
	for _, c := range text[len(TokenPrefix):] {
		if !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", rune(c)) {
			t.Fatalf("token text has %q outside the QR alphanumeric base32 alphabet", c)
		}
	}
	for _, wrapped := range [][]byte{text, append(append([]byte("\r\n  "), text...), "\n\t "...)} {
		parsed, err := ParseJoinToken(wrapped)
		if err != nil {
			t.Fatal(err)
		}
		if parsed.RealmID != token.RealmID || parsed.RealmName != token.RealmName || parsed.Epoch != token.Epoch ||
			!parsed.Key.Equal(token.Key) || fmt.Sprint(len(parsed.Seeds)) != "4" {
			t.Fatal("parsed token differs")
		}
		for index, seed := range parsed.Seeds {
			want := token.Seeds[index]
			if seed.NodeID != want.NodeID || seed.Inbound.InboundID != want.Inbound.InboundID ||
				seed.Inbound.Protocol != want.Inbound.Protocol || strings.Join(seed.Inbound.Locators, ",") != strings.Join(want.Inbound.Locators, ",") ||
				seed.Inbound.TLSCertSHA256 != want.Inbound.TLSCertSHA256 || (seed.Inbound.Reality == nil) != (want.Inbound.Reality == nil) ||
				(seed.Inbound.Reality != nil && *seed.Inbound.Reality != *want.Inbound.Reality) {
				t.Fatalf("seed %d differs: %+v", index, seed)
			}
		}
		if again := encodeText(t, parsed); !bytes.Equal(again, text) {
			t.Fatal("re-encoding a parsed token changes it")
		}
	}
}

// Every single-character change to a token is refused (11 §16 "token
// tampering"): the check catches changes inside the payload, the strict
// base32 rules catch the rest.
func TestJoinTokenRejectsEverySingleCharacterChange(t *testing.T) {
	text := []byte(katTokenText)
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	for index := range text {
		original := text[index]
		replacement := alphabet[(strings.IndexByte(alphabet, original)+1+index)%len(alphabet)]
		if replacement == original {
			replacement = alphabet[(strings.IndexByte(alphabet, original)+2)%len(alphabet)]
		}
		tampered := bytes.Clone(text)
		tampered[index] = replacement
		if _, err := ParseJoinToken(tampered); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("change at %d accepted: %v", index, err)
		}
	}
	for cut := len(TokenPrefix); cut < len(text); cut += 7 {
		if _, err := ParseJoinToken(text[:cut]); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("token truncated to %d accepted", cut)
		}
	}
}

func TestJoinTokenRejectsMalformedText(t *testing.T) {
	text := katTokenText
	body := text[len(TokenPrefix):]
	for name, candidate := range map[string]string{
		"empty":           "",
		"prefix only":     TokenPrefix,
		"no prefix":       body,
		"lower prefix":    "xtj1-" + body,
		"other version":   "XTJ2-" + body,
		"lower body":      TokenPrefix + strings.ToLower(body),
		"padding":         text + "=",
		"inner newline":   text[:40] + "\n" + text[40:],
		"inner space":     text[:40] + " " + text[40:],
		"digit outside":   text[:40] + "1" + text[41:],
		"doubled":         text + body,
		"oversize":        TokenPrefix + strings.Repeat("A", MaxTokenTextSize),
		"oversize spaces": text + strings.Repeat(" ", MaxTokenTextSize),
	} {
		if _, err := ParseJoinToken([]byte(candidate)); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestJoinTokenRejectsNonCanonicalPayloads(t *testing.T) {
	payload := decodePayload(t, []byte(katTokenText))
	var generic map[string]any
	if err := json.Unmarshal(payload, &generic); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseJoinToken(reencode(payload)); err != nil {
		t.Fatalf("control: %v", err)
	}
	replace := func(old, new string) []byte {
		if !bytes.Contains(payload, []byte(old)) {
			t.Fatalf("payload lacks %q", old)
		}
		return bytes.Replace(payload, []byte(old), []byte(new), 1)
	}
	for name, candidate := range map[string][]byte{
		"whitespace":          append([]byte(" "), payload...),
		"trailing newline":    append(bytes.Clone(payload), '\n'),
		"second value":        append(bytes.Clone(payload), []byte(`{}`)...),
		"key order":           replace(`{"epoch":7,"key"`, `{"key"`), /* epoch removed below */
		"duplicate key":       replace(`"v":1}`, `"v":1,"v":1}`),
		"unknown field":       replace(`"v":1}`, `"v":1,"x":1}`),
		"cased key":           replace(`"realm_name"`, `"Realm_Name"`),
		"escaped character":   replace(`Home lab`, `Home\u0020lab`),
		"float epoch":         replace(`"epoch":7`, `"epoch":7.0`),
		"negative epoch":      replace(`"epoch":7`, `"epoch":-7`),
		"string epoch":        replace(`"epoch":7`, `"epoch":"7"`),
		"zero epoch":          replace(`"epoch":7`, `"epoch":0`),
		"version 2":           replace(`"v":1}`, `"v":2}`),
		"padded key":          replace(`Hh8"`, `Hh8="`),
		"standard b64 key":    replace(`"key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"`, `"key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8+"`),
		"zero key":            replace(`AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8`, `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`),
		"short key":           replace(`AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8`, `AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg`),
		"upper realm":         replace(katRealm, strings.ToUpper(katRealm)),
		"empty name":          replace(`"Home lab"`, `""`),
		"control in name":     replace(`Home lab`, `Home\nlab`),
		"null seeds":          replace(`"seeds":[`, `"seeds":null,"z":[`),
		"empty tls pin":       replace(`"protocol":"trojan",`, `"protocol":"trojan","reality":null,`),
		"uppercase cert hash": replace(`03d66dd0`, `03D66DD0`),
	} {
		if name == "key order" {
			candidate = bytes.Replace(candidate, []byte(`"v":1}`), []byte(`"v":1,"epoch":7}`), 1)
		}
		if _, err := ParseJoinToken(reencode(candidate)); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestJoinTokenFieldRules(t *testing.T) {
	base := katToken(t)
	mutate := func(change func(*JoinToken)) JoinToken {
		token := base
		token.Seeds = nil
		for _, seed := range base.Seeds {
			seed.Inbound.Locators = append([]string(nil), seed.Inbound.Locators...)
			if seed.Inbound.Reality != nil {
				pin := *seed.Inbound.Reality
				seed.Inbound.Reality = &pin
			}
			token.Seeds = append(token.Seeds, seed)
		}
		change(&token)
		return token
	}
	seed := func(n int, change func(*SeedInbound)) func(*JoinToken) {
		return func(token *JoinToken) { change(&token.Seeds[n].Inbound) }
	}
	invalid := map[string]JoinToken{
		"no seeds":         mutate(func(t *JoinToken) { t.Seeds = nil }),
		"five seeds":       mutate(func(t *JoinToken) { t.Seeds = append(t.Seeds, t.Seeds[0], t.Seeds[0], t.Seeds[0]) }),
		"duplicate seed":   mutate(func(t *JoinToken) { t.Seeds[1].NodeID = t.Seeds[0].NodeID }),
		"legacy node":      mutate(func(t *JoinToken) { t.Seeds[0].NodeID = "node-0123456789abcdef0123456789abcdef" }),
		"zero key":         mutate(func(t *JoinToken) { t.Key = Key{} }),
		"bad realm":        mutate(func(t *JoinToken) { t.RealmID = "realm-x" }),
		"epoch 0":          mutate(func(t *JoinToken) { t.Epoch = 0 }),
		"long name":        mutate(func(t *JoinToken) { t.RealmName = strings.Repeat("n", MaxRealmNameBytes+1) }),
		"invalid utf8":     mutate(func(t *JoinToken) { t.RealmName = "\xff" }),
		"line separator":   mutate(func(t *JoinToken) { t.RealmName = "a b" }),
		"bad inbound":      mutate(seed(0, func(in *SeedInbound) { in.InboundID = "-x" })),
		"ss2022":           mutate(seed(0, func(in *SeedInbound) { in.Protocol = "shadowsocks-2022" })),
		"no locators":      mutate(seed(0, func(in *SeedInbound) { in.Locators = nil })),
		"five locators":    mutate(seed(1, func(in *SeedInbound) { in.Locators = []string{"a:1", "b:1", "c:1", "d:1", "e:1"} })),
		"dup locator":      mutate(seed(1, func(in *SeedInbound) { in.Locators = []string{"a:1", "a:1"} })),
		"port 0":           mutate(seed(1, func(in *SeedInbound) { in.Locators = []string{"a.example:0"} })),
		"port 65536":       mutate(seed(1, func(in *SeedInbound) { in.Locators = []string{"a.example:65536"} })),
		"port leading 0":   mutate(seed(1, func(in *SeedInbound) { in.Locators = []string{"a.example:0443"} })),
		"no port":          mutate(seed(1, func(in *SeedInbound) { in.Locators = []string{"a.example"} })),
		"bare ipv6":        mutate(seed(1, func(in *SeedInbound) { in.Locators = []string{"2001:db8::1:443"} })),
		"ipv6 zone":        mutate(seed(1, func(in *SeedInbound) { in.Locators = []string{"[fe80::1%eth0]:443"} })),
		"long ipv6":        mutate(seed(1, func(in *SeedInbound) { in.Locators = []string{"[2001:0db8::1]:443"} })),
		"url":              mutate(seed(1, func(in *SeedInbound) { in.Locators = []string{"https://a.example:443"} })),
		"underscore host":  mutate(seed(1, func(in *SeedInbound) { in.Locators = []string{"a_b.example:443"} })),
		"both pins":        mutate(seed(0, func(in *SeedInbound) { in.TLSCertSHA256 = strings.Repeat("a", 64) })),
		"no pin":           mutate(seed(1, func(in *SeedInbound) { in.TLSCertSHA256 = "" })),
		"short cert hash":  mutate(seed(1, func(in *SeedInbound) { in.TLSCertSHA256 = "abcd" })),
		"reality h2":       mutate(seed(0, func(in *SeedInbound) { in.Protocol = ProtocolHysteria2 })),
		"reality key":      mutate(seed(0, func(in *SeedInbound) { in.Reality.PublicKey = "not-a-key" })),
		"reality zero key": mutate(seed(0, func(in *SeedInbound) { in.Reality.PublicKey = strings.Repeat("A", 43) })),
		"short id odd":     mutate(seed(0, func(in *SeedInbound) { in.Reality.ShortID = "abc" })),
		"short id long":    mutate(seed(0, func(in *SeedInbound) { in.Reality.ShortID = strings.Repeat("a", 18) })),
		"short id upper":   mutate(seed(0, func(in *SeedInbound) { in.Reality.ShortID = "AB" })),
		"server name":      mutate(seed(0, func(in *SeedInbound) { in.Reality.ServerName = "" })),
		"server name dot":  mutate(seed(0, func(in *SeedInbound) { in.Reality.ServerName = "example.com." })),
	}
	for name, token := range invalid {
		if _, err := EncodeJoinToken(token); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("encode %s: %v", name, err)
		}
	}
	valid := map[string]JoinToken{
		"empty short id": mutate(seed(0, func(in *SeedInbound) { in.Reality.ShortID = "" })),
		"single seed":    mutate(func(t *JoinToken) { t.Seeds = t.Seeds[:1] }),
		"four locators":  mutate(seed(1, func(in *SeedInbound) { in.Locators = []string{"a:1", "b:2", "1.2.3.4:3", "[::]:4"} })),
	}
	for name, token := range valid {
		text, err := EncodeJoinToken(token)
		if err != nil {
			t.Errorf("encode %s: %v", name, err)
			continue
		}
		if _, err := ParseJoinToken(text.Bytes()); err != nil {
			t.Errorf("parse %s: %v", name, err)
		}
	}
}

// Errors name a field at most; they never carry token text or key material.
func TestJoinTokenErrorsDoNotEchoInput(t *testing.T) {
	payload := decodePayload(t, []byte(katTokenText))
	candidates := [][]byte{
		[]byte(katTokenText[:len(katTokenText)-3] + "AAA"),
		reencode(bytes.Replace(payload, []byte(`"epoch":7`), []byte(`"epoch":0`), 1)),
		reencode(bytes.Replace(payload, []byte(`203.0.113.7:443`), []byte(`203.0.113.7:0`), 1)),
		reencode(bytes.Replace(payload, []byte(`"v":1}`), []byte(`"v":1,"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8":1}`), 1)),
		[]byte("XTJ1-" + strings.Repeat("Q", 200)),
	}
	secretFragments := []string{"AAECAwQFBgcICQoLDA0O", katTokenText[5:40], "203.0.113.7", "Home lab", katRealm}
	for index, candidate := range candidates {
		_, err := ParseJoinToken(candidate)
		if !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("candidate %d: %v", index, err)
		}
		for _, fragment := range secretFragments {
			if strings.Contains(err.Error(), fragment) {
				t.Errorf("candidate %d error %q echoes input", index, err)
			}
		}
	}
	if _, err := EncodeJoinToken(JoinToken{RealmID: katRealm, RealmName: "n", Epoch: 1, Key: katKey(t, 0)}); err == nil ||
		strings.Contains(err.Error(), "AAECAwQF") {
		t.Fatalf("encode error %v", err)
	}
}

func TestTokenTextIsRedacted(t *testing.T) {
	text, err := EncodeJoinToken(katToken(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		for _, value := range []any{text, &text, struct{ T TokenText }{text}, struct{ t TokenText }{text}} {
			if out := fmt.Sprintf(verb, value); strings.Contains(out, katTokenText[5:20]) {
				t.Fatalf("%s printed the token: %q", verb, out)
			}
		}
	}
	if _, err := json.Marshal(struct{ T TokenText }{text}); err == nil {
		t.Fatal("token text marshaled")
	}
	copyBytes := text.Bytes()
	copyBytes[0] = 'x'
	if string(text.Bytes()) != katTokenText {
		t.Fatal("Bytes exposed the token's own storage")
	}
	if (TokenText{}).Bytes() != nil {
		t.Fatal("zero TokenText has bytes")
	}
}

func FuzzParseJoinToken(f *testing.F) {
	f.Add([]byte(katTokenText))
	f.Add([]byte(TokenPrefix))
	f.Add([]byte("XTJ1-AAAA"))
	f.Add([]byte(" \n" + katTokenText + "\n"))
	payload, err := tokenEncoding.DecodeString(katTokenText[len(TokenPrefix):])
	if err == nil {
		f.Add(reencode(payload[:len(payload)-tokenCheckSize]))
		f.Add(reencode([]byte(`{"v":1}`)))
		f.Add(reencode([]byte(`{}`)))
	}
	f.Fuzz(func(t *testing.T, text []byte) {
		token, err := ParseJoinToken(text)
		if err != nil {
			if !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("error %v does not wrap ErrInvalidToken", err)
			}
			return
		}
		// Anything accepted is canonical: it re-encodes to the same text.
		again, err := EncodeJoinToken(token)
		if err != nil {
			t.Fatalf("accepted token does not re-encode: %v", err)
		}
		if !bytes.Equal(again.Bytes(), bytes.TrimSpace(text)) {
			t.Fatalf("accepted token is not canonical")
		}
		if token.Key.IsZero() || token.Epoch < realm.FirstEpoch || len(token.Seeds) == 0 {
			t.Fatal("accepted token is incomplete")
		}
		for _, seed := range token.Seeds {
			if _, err := identity.ParseNodeID(string(seed.NodeID)); err != nil {
				t.Fatal("accepted token has a non-canonical seed")
			}
		}
	})
}

// FuzzParseJoinTokenPayload fuzzes the JSON layer behind a valid check, where
// byte-level fuzzing of the text rarely reaches.
func FuzzParseJoinTokenPayload(f *testing.F) {
	payload, err := tokenEncoding.DecodeString(katTokenText[len(TokenPrefix):])
	if err == nil {
		f.Add(payload[:len(payload)-tokenCheckSize])
	}
	f.Add([]byte(`{"v":1}`))
	f.Fuzz(func(t *testing.T, payload []byte) {
		text := reencode(payload)
		token, err := ParseJoinToken(text)
		if err != nil {
			if !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("error %v does not wrap ErrInvalidToken", err)
			}
			return
		}
		again, err := EncodeJoinToken(token)
		if err != nil || !bytes.Equal(again.Bytes(), text) {
			t.Fatalf("accepted payload is not canonical: %v", err)
		}
	})
}

// Known answers for the token (see kat_test.go for provenance).
const katSecondNode = "xtier-v2-ed25519-k3rqpdzy2g6ie2qymwhgknqxxjdhmspzu32qficikq7hna34cpsq"

// The token vector was produced by the same independent generator: canonical
// JSON with sorted keys, the 8-byte check and upper-case unpadded base32.
const katTokenText = "XTJ1-PMRGK4DPMNUCEORXFQRGWZLZEI5CEQKBIVBUC52RIZBGOY2JINIW6TCEIEYE6RDYIFJEK2CNKVDFEWKYI5BGWYKHPB3WISDIHARCYITSMVQWY3K7NFSCEORCOJSWC3DNFVRWC2LSMVSXS5LDOVWGE33HMF5GI2LOOJ4WQ2JWMQ2CELBCOJSWC3DNL5XGC3LFEI5CESDPNVSSA3DBMIRCYITTMVSWI4ZCHJNXWITJNZRG65LOMQRDU6ZCNFXGE33VNZSF62LEEI5CE3TPMRSS22LOEIWCE3DPMNQXI33SOMRDUWZCGIYDGLRQFYYTCMZOG45DINBTEIWCEWZSGAYDCOTEMI4DUORXLU5DINBTEJOSYITQOJXXI33DN5WCEORCOZWGK43TEIWCE4TFMFWGS5DZEI5HWITQOVRGY2LDL5VWK6JCHIRFSR2GNFMTEUTMLJWWI33BK5YHEYSHGF2WEM2CPBRW4TRQMRMFUM3FJBWDMZJTPA4WM3RYEIWCE43FOJ3GK4S7NZQW2ZJCHIRHO53XFZSXQYLNOBWGKLTDN5WSELBCONUG64TUL5UWIIR2EIYDCMRTMFRGGZBCPV6SYITON5SGKX3JMQRDUITYORUWK4RNOYZC2ZLEGI2TKMJZFVQWK6DQNBRTI43FNA2W26DDPF5GO4TUM43XG23EMNQTI6DONZWWE4TTON2GI3TMNBQTG4BTMRYGU5JWNFVHCIT5FR5SE2LOMJXXK3TEEI5HWITJNZRG65LOMRPWSZBCHIRHI3DTFVUW4IRMEJWG6Y3BORXXE4ZCHJNSE3TPMRSS2YROMV4GC3LQNRSS43TFOQ5DQNBUGMRF2LBCOBZG65DPMNXWYIR2EJ2HE33KMFXCELBCORWHGX3DMVZHIX3TNBQTENJWEI5CEMBTMQ3DMZDEGA4DQMZVMMYWGYJTMYYTEODDMNSWCY3EGFTDGMLBMM4TIMJWGMYDSNTCGIYGMNBUGVQWKOBUGI4DKYTDGA4DGMTEG4ZCE7JMEJXG6ZDFL5UWIIR2EJ4HI2LFOIWXMMRNMVSDENJVGE4S22ZTOJYXAZD2PEZGONTJMUZHC6LNO5UGO23OOF4HQ2TENBWXG4D2OUZTE4LGNFRWS23RG5UG4YJTGRRXA43REJ6V2LBCOYRDUML5YXS3QYP72EH7S"

func katToken(t *testing.T) JoinToken {
	t.Helper()
	certificate := sha256.Sum256([]byte("certificate"))
	return JoinToken{
		RealmID: katRealm, RealmName: "Home lab", Epoch: katEpoch, Key: katKey(t, 0x00),
		Seeds: []TokenSeed{
			{NodeID: katTarget, Inbound: SeedInbound{
				InboundID: katInbound, Protocol: ProtocolVLESS,
				Locators: []string{"203.0.113.7:443", "[2001:db8::7]:443"},
				Reality: &RealityPin{
					PublicKey:  "YGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn8",
					ShortID:    "0123abcd",
					ServerName: "www.example.com",
				},
			}},
			{NodeID: katSecondNode, Inbound: SeedInbound{
				InboundID: "tls-in", Protocol: ProtocolTrojan,
				Locators:      []string{"node-b.example.net:8443"},
				TLSCertSHA256: hex.EncodeToString(certificate[:]),
			}},
		},
	}
}

func TestKnownAnswerJoinToken(t *testing.T) {
	text, err := EncodeJoinToken(katToken(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(text.Bytes()); got != katTokenText {
		t.Fatalf("token text differs from the independent vector:\n got %s\nwant %s", got, katTokenText)
	}
	parsed, err := ParseJoinToken([]byte(katTokenText))
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.Key.Equal(katKey(t, 0x00)) || parsed.RealmID != katRealm || parsed.Epoch != katEpoch || len(parsed.Seeds) != 2 {
		t.Fatal("parsed token differs from the vector inputs")
	}
}
