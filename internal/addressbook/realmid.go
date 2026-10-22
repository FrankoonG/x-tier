package addressbook

import (
	"encoding/base32"
	"strings"

	"github.com/FrankoonG/x-tier/internal/realm"
)

var realmIDEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// ValidRealmID reports whether id is in the canonical realm ID text form of
// 11 §3.2: "realm-" plus the 26-character lower-case unpadded base32 body of
// 16 random bytes, with zero padding bits so each ID has one spelling.
//
// It must accept exactly what realm.ParseRealmID accepts; the engine checks
// syntax here so record validation does not depend on the realm state code.
func ValidRealmID(id realm.RealmID) bool {
	text := string(id)
	body, ok := strings.CutPrefix(text, realm.RealmIDPrefix)
	if !ok || len(text) != realm.RealmIDTextLength || body != strings.ToLower(body) {
		return false
	}
	raw, err := realmIDEncoding.DecodeString(strings.ToUpper(body))
	if err != nil || len(raw) != realm.RealmIDSize {
		return false
	}
	return strings.ToLower(realmIDEncoding.EncodeToString(raw)) == body
}
