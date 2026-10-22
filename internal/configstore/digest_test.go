package configstore

import (
	"testing"
)

func TestContentDigestIsStableAcrossMapInsertionOrder(t *testing.T) {
	first := DefaultConfig()
	first.Revision = 7
	first.GeoData = map[string]string{}
	first.GeoData["z"] = "zz"
	first.GeoData["a"] = "aa"

	second := DefaultConfig()
	second.Revision = 7
	second.GeoData = map[string]string{}
	second.GeoData["a"] = "aa"
	second.GeoData["z"] = "zz"

	firstDigest, err := ContentDigest(first)
	if err != nil {
		t.Fatal(err)
	}
	secondDigest, err := ContentDigest(second)
	if err != nil {
		t.Fatal(err)
	}
	if firstDigest != secondDigest {
		t.Fatal("equivalent configurations produced different content digests")
	}
}

func TestContentDigestIncludesRevisionAndSecretFields(t *testing.T) {
	base := DefaultConfig()
	base.Revision = 7
	base.Users = map[string]User{"u": {ID: "u", Username: "user", Credentials: map[string]UserCredential{"socks": {Enabled: true, Kind: "password", Secret: "first-secret"}}}}

	baseDigest, err := ContentDigest(base)
	if err != nil {
		t.Fatal(err)
	}

	changedRevision := base
	changedRevision.Revision++
	revisionDigest, err := ContentDigest(changedRevision)
	if err != nil {
		t.Fatal(err)
	}
	if revisionDigest == baseDigest {
		t.Fatal("revision change did not change content digest")
	}

	changedSecret := base
	changedSecret.Users = map[string]User{"u": {ID: "u", Username: "user", Credentials: map[string]UserCredential{"socks": {Enabled: true, Kind: "password", Secret: "second-secret"}}}}
	secretDigest, err := ContentDigest(changedSecret)
	if err != nil {
		t.Fatal(err)
	}
	if secretDigest == baseDigest {
		t.Fatal("secret change did not change content digest")
	}
}
