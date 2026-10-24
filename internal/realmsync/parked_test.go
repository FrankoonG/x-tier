package realmsync

import (
	"context"
	"errors"
	"testing"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
)

// Only a record whose writer the view does not place yet is parked, at most
// maxParkedRotations of them; a retry takes the tree's records out of the
// park before offering them again, and one still unplaced parks again.
func TestOnlyARotationByAnUnplacedWriterIsParked(t *testing.T) {
	_, id, a, b, _ := threeMembers(t)
	record, err := a.store.Rotate(id, realmstate.View{})
	if err != nil {
		t.Fatal(err)
	}
	tree := realm.TreeOf(id)
	b.svc.park(tree, record, realmstate.ErrRejected)
	b.svc.park(tree, record, errors.New("other"))
	if len(b.svc.parked.records) != 0 {
		t.Fatal("a record refused for another reason was parked")
	}
	b.svc.park(tree, record, realmstate.ErrWriterNotPlaced)
	b.svc.park(tree, record, realmstate.ErrWriterNotPlaced)
	if len(b.svc.parked.records) != 1 {
		t.Fatalf("parked %d records, want the one", len(b.svc.parked.records))
	}
	b.svc.retryParked(context.Background(), realm.TreeOf("realm-xxxxxxxxxxxxxxxxxxxxxxxxxx"))
	if len(b.svc.parked.records) != 1 {
		t.Fatal("a retry of another tree took the record")
	}
	b.svc.retryParked(context.Background(), tree)
	b.wait()
	if len(b.svc.parked.records) != 0 {
		t.Fatal("the retried record, applied, stayed parked")
	}
	if got := b.info(t, id); got.Epoch != 2 {
		t.Fatalf("the retried record was not applied: %+v", got)
	}
}
