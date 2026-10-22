package addressbook

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/FrankoonG/x-tier/internal/realm"
)

// This is intentionally a test-only file adapter. It does not claim the
// no-follow/ownership/durable-fence guarantees of the production statestore.
// The separate fence models a trusted monotonic anchor; production integration
// must retain it outside a rollbackable snapshot and serialize governance too.
type atomicFileFixture struct {
	mu                                          sync.Mutex
	directory                                   string
	failBefore, failAfterFence, failAfterCommit bool
}

func (s *atomicFileFixture) read() (Snapshot, error) {
	body, bodyErr := os.ReadFile(filepath.Join(s.directory, "records.json"))
	anchor, anchorErr := os.ReadFile(filepath.Join(s.directory, "trusted-fence.json"))
	if errors.Is(bodyErr, fs.ErrNotExist) && errors.Is(anchorErr, fs.ErrNotExist) {
		return Snapshot{}, nil
	}
	if bodyErr != nil || anchorErr != nil {
		return Snapshot{}, ErrRollback
	}
	var fence Fence
	if json.Unmarshal(anchor, &fence) != nil {
		return Snapshot{}, ErrRollback
	}
	return Snapshot{Data: body, Fence: fence}, nil
}
func (s *atomicFileFixture) Update(ctx context.Context, book realm.RealmID, update func(Snapshot) (Snapshot, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, err := s.read()
	if err != nil {
		return err
	}
	next, err := update(current)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if next.Fence.RealmID != book || next.Fence.Revision < current.Fence.Revision ||
		len(current.Data) > 0 && next.Fence.Revision == current.Fence.Revision && next.Fence.Digest != current.Fence.Digest {
		return ErrRollback
	}
	if s.failBefore {
		return errors.New("fixture persistence unavailable")
	}
	anchor, err := json.Marshal(next.Fence)
	if err != nil {
		return err
	}
	if err := replaceFixtureFile(s.directory, "trusted-fence.json", anchor); err != nil {
		return err
	}
	if s.failAfterFence {
		return ErrCommitUnknown
	}
	if err := replaceFixtureFile(s.directory, "records.json", next.Data); err != nil {
		return ErrCommitUnknown
	}
	if s.failAfterCommit {
		return ErrCommitUnknown
	}
	return nil
}
func replaceFixtureFile(directory, name string, data []byte) error {
	file, err := os.CreateTemp(directory, ".record-fixture-*")
	if err != nil {
		return err
	}
	path := file.Name()
	defer os.Remove(path)
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(path, filepath.Join(directory, name)); err != nil {
		return err
	}
	// Windows directory handles do not support File.Sync through this API.
	// The fixture proves logical reopen behavior there, not Windows power loss.
	if runtime.GOOS != "windows" {
		dir, err := os.Open(directory)
		if err != nil {
			return err
		}
		defer dir.Close()
		return dir.Sync()
	}
	return nil
}

func TestAtomicFileFixtureRestartRetainsWatermarkForkAndTombstone(t *testing.T) {
	for _, mode := range []string{"watermark", "fork", "tombstone"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			directory := t.TempDir()
			store := &atomicFileFixture{directory: directory}
			first := f.sign(t, f.header(t, RelayOffer, "edge", 1, ""), `{"resource_id":"edge","name":"first"}`)
			if _, err := Ingest(context.Background(), store, f.auth(), fixtureSchema(), first.Bytes(), f.now, f.limits); err != nil {
				t.Fatal(err)
			}
			var latest SignedRecord
			switch mode {
			case "watermark":
				latest = f.sign(t, f.header(t, RelayOffer, "edge", 2, first.Digest()), `{"resource_id":"edge","name":"second"}`)
			case "fork":
				latest = f.sign(t, f.header(t, RelayOffer, "edge", 1, ""), `{"resource_id":"edge","name":"conflict"}`)
			case "tombstone":
				latest = f.sign(t, f.header(t, RelayOffer, "edge", 2, first.Digest()), `{"resource_id":"edge","tombstone":true}`)
			}
			if _, err := Ingest(context.Background(), store, f.auth(), fixtureSchema(), latest.Bytes(), f.now, f.limits); err != nil {
				t.Fatal(err)
			}
			reopened := &atomicFileFixture{directory: directory}
			snapshot, err := reopened.read()
			if err != nil {
				t.Fatal(err)
			}
			state, err := RestoreSnapshot(snapshot, f.limits)
			if err != nil {
				t.Fatal(err)
			}
			view, _ := state.Lookup(first.Header().StreamID, f.now)
			if state.Revision() != 2 {
				t.Fatal("restart lost monotonic generation")
			}
			if mode == "fork" && !view.Quarantined {
				t.Fatal("restart lost fork quarantine")
			}
			if mode == "tombstone" && !view.Tombstone {
				t.Fatal("restart lost signed tombstone")
			}
			if mode == "watermark" && view.Header.Sequence != 2 {
				t.Fatal("restart rolled back head sequence")
			}
			if _, err := Ingest(context.Background(), reopened, f.auth(), fixtureSchema(), first.Bytes(), f.now, f.limits); err == nil {
				t.Fatal("restart accepted an old record as a new head")
			}
		})
	}
}

func TestFailedAndUncertainPersistenceNeverReturnsOptimisticSuccess(t *testing.T) {
	f := newFixture(t)
	directory := t.TempDir()
	store := &atomicFileFixture{directory: directory}
	first := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"first"}`)
	if _, err := Ingest(context.Background(), store, f.auth(), fixtureSchema(), first.Bytes(), f.now, f.limits); err != nil {
		t.Fatal(err)
	}
	second := f.sign(t, f.header(t, NodeProfile, "", 2, first.Digest()), `{"name":"second"}`)
	store.failBefore = true
	result, err := Ingest(context.Background(), store, f.auth(), fixtureSchema(), second.Bytes(), f.now, f.limits)
	if err == nil || result != (Result{}) {
		t.Fatal("failed commit reported a head")
	}
	before, err := store.read()
	if err != nil {
		t.Fatal(err)
	}
	if before.Fence.Revision != 1 {
		t.Fatal("failed persistence advanced trusted state")
	}
	store.failBefore = false
	store.failAfterCommit = true
	result, err = Ingest(context.Background(), store, f.auth(), fixtureSchema(), second.Bytes(), f.now, f.limits)
	if !errors.Is(err, ErrCommitUnknown) || result != (Result{}) {
		t.Fatal("uncertain commit claimed success")
	}
	reopened := &atomicFileFixture{directory: directory}
	result, err = Ingest(context.Background(), reopened, f.auth(), fixtureSchema(), second.Bytes(), f.now, f.limits)
	if err != nil || result.Outcome != Duplicate || result.Revision != 2 {
		t.Fatal("readback/retry did not recognize actually committed record", err)
	}
}

func TestInterruptedFencePublicationFailsClosedWithoutResettingBook(t *testing.T) {
	f := newFixture(t)
	directory := t.TempDir()
	store := &atomicFileFixture{directory: directory}
	first := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"first"}`)
	if _, err := Ingest(context.Background(), store, f.auth(), fixtureSchema(), first.Bytes(), f.now, f.limits); err != nil {
		t.Fatal(err)
	}
	second := f.sign(t, f.header(t, NodeProfile, "", 2, first.Digest()), `{"name":"second"}`)
	store.failAfterFence = true
	if _, err := Ingest(context.Background(), store, f.auth(), fixtureSchema(), second.Bytes(), f.now, f.limits); !errors.Is(err, ErrCommitUnknown) {
		t.Fatal("interrupted publication not reported unknown")
	}
	reopened := &atomicFileFixture{directory: directory}
	if _, err := Ingest(context.Background(), reopened, f.auth(), fixtureSchema(), first.Bytes(), f.now, f.limits); !errors.Is(err, ErrRollback) {
		t.Fatal("old snapshot accepted under newer trusted fence")
	}
	if err := os.Remove(filepath.Join(directory, "records.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := Ingest(context.Background(), reopened, f.auth(), fixtureSchema(), first.Bytes(), f.now, f.limits); !errors.Is(err, ErrRollback) {
		t.Fatal("missing initialized snapshot became an empty new book")
	}
}

func TestCapacityReservesForkEvidenceAndSchemaFailuresDoNotPublish(t *testing.T) {
	f := newFixture(t)
	state := mustState(t, f.book)
	first := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"first"}`)
	state, _ = f.apply(t, state, first)
	snapshot, err := EncodeSnapshot(state, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	f.limits.MaxSnapshotBytes = len(snapshot.Data) + f.limits.MaxEnvelopeBytes + 256
	other := f.sign(t, f.header(t, NodePresence, "", 1, ""), `{"name":"second stream"}`)
	if _, _, err := Apply(context.Background(), state, other.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrLimit) {
		t.Fatal("store consumed its reserved evidence budget")
	}
	conflict := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"conflict"}`)
	forked, _, err := Apply(context.Background(), state, conflict.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits)
	if err != nil {
		t.Fatal("reserved fork evidence could not be persisted", err)
	}
	if _, _, ok := forked.ForkEvidence(first.Header().StreamID); !ok {
		t.Fatal("fork was not quarantined")
	}
	bad := f.sign(t, f.header(t, NodeProfile, "", 2, first.Digest()), `{"unexpected":"sensitive-payload"}`)
	_, _, err = Apply(context.Background(), state, bad.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits)
	if !errors.Is(err, ErrSchema) || state.Revision() != 1 {
		t.Fatal("invalid business payload changed state")
	}
}
