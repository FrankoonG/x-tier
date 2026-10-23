package realmstate

import (
	"errors"
	"time"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// keyMaterial is one realm key as the state machine sees it: opaque, never
// inspected, only passed back to the backend that produced it.
type keyMaterial interface{ realmKeyMaterial() }

// keyBackend is the only place the state machine touches key material. The
// production backend is realmkey (derivation, HPKE delivery, MAC, keyring);
// the state machine never computes anything secret itself.
type keyBackend interface {
	generate() (keyMaterial, error)
	fingerprint(key keyMaterial, id realm.RealmID, epoch realm.Epoch) (string, error)
	mac(key keyMaterial, id realm.RealmID, epoch realm.Epoch, data []byte) ([]byte, error)
	verifyMAC(key keyMaterial, id realm.RealmID, epoch realm.Epoch, data, mac []byte) bool
	seal(recipient realmkey.RecipientPublicKey, context realmkey.DeliveryContext, key keyMaterial) ([]byte, error)
	open(context realmkey.DeliveryContext, sealed []byte) (keyMaterial, error)
	recipientPublic() realmkey.RecipientPublicKey

	current(id realm.RealmID) (realm.Epoch, keyMaterial, bool)
	at(id realm.RealmID, epoch realm.Epoch) (keyMaterial, bool)
	install(id realm.RealmID, epoch realm.Epoch, key keyMaterial, at time.Time) error
	replaceCurrent(id realm.RealmID, epoch realm.Epoch, key keyMaterial) error
	forget(id realm.RealmID)
	prune(now time.Time)
	realms() []realm.RealmID
	exportSecret() ([]byte, error)
	importSecret(data []byte) error
	token(id realm.RealmID, name string, epoch realm.Epoch, seeds []realmkey.TokenSeed) (realmkey.TokenText, error)
	tokenKey(token realmkey.JoinToken) keyMaterial
	keyRing() *realmkey.KeyRing

	// installGrant records an unwrapped forward grant; the result says
	// whether the ring changed. forgetGrant drops one; grantPairs lists
	// the (ancestor, grantee) pairs held.
	installGrant(grant realmkey.Grant) (bool, error)
	forgetGrant(ancestor, grantee realm.RealmID) bool
	grantPairs() [][2]realm.RealmID
}

var errForeignKey = errors.New("realmstate: key material from another backend")

// realKey wraps a realmkey.Key so it satisfies keyMaterial.
type realKey struct{ key realmkey.Key }

func (realKey) realmKeyMaterial() {}

func unwrap(key keyMaterial) (realmkey.Key, error) {
	wrapped, ok := key.(realKey)
	if !ok || wrapped.key.IsZero() {
		return realmkey.Key{}, errForeignKey
	}
	return wrapped.key, nil
}

// realmkeyBackend binds the state machine to internal/realmkey.
type realmkeyBackend struct {
	ring      *realmkey.KeyRing
	recipient realmkey.RecipientKey
}

func newRealmkeyBackend(recipient realmkey.RecipientKey) *realmkeyBackend {
	return &realmkeyBackend{ring: realmkey.NewKeyRing(), recipient: recipient}
}

func (b *realmkeyBackend) generate() (keyMaterial, error) {
	key, err := realmkey.GenerateKey()
	if err != nil {
		return nil, err
	}
	return realKey{key}, nil
}

func (b *realmkeyBackend) root(key keyMaterial, id realm.RealmID, epoch realm.Epoch) (realmkey.Root, error) {
	raw, err := unwrap(key)
	if err != nil {
		return realmkey.Root{}, err
	}
	return realmkey.DeriveRoot(raw, id, epoch)
}

func (b *realmkeyBackend) fingerprint(key keyMaterial, id realm.RealmID, epoch realm.Epoch) (string, error) {
	root, err := b.root(key, id, epoch)
	if err != nil {
		return "", err
	}
	fingerprint, err := root.Fingerprint()
	if err != nil {
		return "", err
	}
	return fingerprint.String(), nil
}

func (b *realmkeyBackend) directoryKey(key keyMaterial, id realm.RealmID, epoch realm.Epoch) (realmkey.DirectoryKey, error) {
	root, err := b.root(key, id, epoch)
	if err != nil {
		return realmkey.DirectoryKey{}, err
	}
	return root.DirectoryKey()
}

func (b *realmkeyBackend) mac(key keyMaterial, id realm.RealmID, epoch realm.Epoch, data []byte) ([]byte, error) {
	directory, err := b.directoryKey(key, id, epoch)
	if err != nil {
		return nil, err
	}
	return directory.MAC(data)
}

func (b *realmkeyBackend) verifyMAC(key keyMaterial, id realm.RealmID, epoch realm.Epoch, data, mac []byte) bool {
	directory, err := b.directoryKey(key, id, epoch)
	return err == nil && directory.Verify(data, mac)
}

func (b *realmkeyBackend) seal(recipient realmkey.RecipientPublicKey, context realmkey.DeliveryContext, key keyMaterial) ([]byte, error) {
	raw, err := unwrap(key)
	if err != nil {
		return nil, err
	}
	return realmkey.SealKey(recipient, context, raw)
}

func (b *realmkeyBackend) open(context realmkey.DeliveryContext, sealed []byte) (keyMaterial, error) {
	key, err := realmkey.OpenKey(b.recipient, context, sealed)
	if err != nil {
		return nil, err
	}
	return realKey{key}, nil
}

func (b *realmkeyBackend) recipientPublic() realmkey.RecipientPublicKey { return b.recipient.Public() }

func (b *realmkeyBackend) current(id realm.RealmID) (realm.Epoch, keyMaterial, bool) {
	entry, ok := b.ring.Current(id)
	if !ok {
		return 0, nil, false
	}
	return entry.Epoch, realKey{entry.Key}, true
}

func (b *realmkeyBackend) at(id realm.RealmID, epoch realm.Epoch) (keyMaterial, bool) {
	entry, ok := b.ring.At(id, epoch)
	if !ok {
		return nil, false
	}
	return realKey{entry.Key}, true
}

func (b *realmkeyBackend) install(id realm.RealmID, epoch realm.Epoch, key keyMaterial, at time.Time) error {
	raw, err := unwrap(key)
	if err != nil {
		return err
	}
	return b.ring.Install(id, epoch, raw, at)
}

func (b *realmkeyBackend) replaceCurrent(id realm.RealmID, epoch realm.Epoch, key keyMaterial) error {
	raw, err := unwrap(key)
	if err != nil {
		return err
	}
	return b.ring.ReplaceCurrent(id, epoch, raw)
}

func (b *realmkeyBackend) forget(id realm.RealmID)       { b.ring.Forget(id) }
func (b *realmkeyBackend) prune(now time.Time)           { b.ring.Prune(now) }
func (b *realmkeyBackend) realms() []realm.RealmID       { return b.ring.Realms() }
func (b *realmkeyBackend) exportSecret() ([]byte, error) { return b.ring.ExportSecret() }

// importSecret loads the keyring object; nil (no object yet) is an empty ring.
// The ring is replaced in place: KeyRing hands the same pointer to the
// inbound compiler, which must follow a reload rather than keep a ring the
// store no longer writes to.
func (b *realmkeyBackend) importSecret(data []byte) error {
	ring := realmkey.NewKeyRing()
	if data != nil {
		imported, err := realmkey.ImportKeyRing(data)
		if err != nil {
			return err
		}
		ring = imported
	}
	if b.ring == nil {
		b.ring = ring
		return nil
	}
	b.ring.ReplaceAll(ring)
	return nil
}

func (b *realmkeyBackend) token(id realm.RealmID, name string, epoch realm.Epoch, seeds []realmkey.TokenSeed) (realmkey.TokenText, error) {
	entry, ok := b.ring.At(id, epoch)
	if !ok {
		return realmkey.TokenText{}, ErrUnknownRealm
	}
	return realmkey.EncodeJoinToken(realmkey.JoinToken{RealmID: id, RealmName: name, Epoch: epoch, Key: entry.Key, Seeds: seeds})
}

func (b *realmkeyBackend) tokenKey(token realmkey.JoinToken) keyMaterial { return realKey{token.Key} }

func (b *realmkeyBackend) keyRing() *realmkey.KeyRing { return b.ring }

func (b *realmkeyBackend) installGrant(grant realmkey.Grant) (bool, error) {
	if held, ok := b.ring.Grant(grant.Ancestor(), grant.Grantee()); ok && held.Equal(grant) {
		return false, nil
	}
	if err := b.ring.InstallGrant(grant); err != nil {
		return false, err
	}
	return true, nil
}

func (b *realmkeyBackend) forgetGrant(ancestor, grantee realm.RealmID) bool {
	if _, ok := b.ring.Grant(ancestor, grantee); !ok {
		return false
	}
	b.ring.ForgetGrant(ancestor, grantee)
	return true
}

func (b *realmkeyBackend) grantPairs() [][2]realm.RealmID {
	var out [][2]realm.RealmID
	for _, grant := range b.ring.Grants() {
		out = append(out, [2]realm.RealmID{grant.Ancestor(), grant.Grantee()})
	}
	return out
}
