package bootstrapauth

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/enrollment"
)

func TestIndependentFixedFramingAndTranscriptVector(t *testing.T) {
	// These complete canonical bytes and hashes were independently generated
	// with Python struct/json/hashlib. They test the wire recipe, not crypto
	// primitive correctness or authorization of the synthetic artifacts.
	raw, err := os.ReadFile("testdata/codec-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector map[string]string
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	frames := make([][]byte, 4)
	var start startWire
	var challenge challengeWire
	var proof applicantProof
	var result resultWire
	objects := []any{&start, &challenge, &proof, &result}
	for i, key := range []string{"f1_hex", "f2_hex", "f3_hex", "f4_hex"} {
		frame, err := hex.DecodeString(vector[key])
		if err != nil {
			t.Fatal(err)
		}
		frames[i] = frame
		if _, err := readFrame(bytes.NewReader(frame), byte(i+1), objects[i]); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		round, err := encodeFrame(byte(i+1), objects[i])
		if err != nil || !bytes.Equal(round, frame) {
			t.Fatalf("%s frame changed", key)
		}
	}
	c, err := canon(challenge.Context)
	if err != nil || string(c) != vector["context"] {
		t.Fatal("C grammar changed")
	}
	info := append([]byte("xtier/bootstrap-live-challenge/v1\x00"), binary.BigEndian.AppendUint32(nil, uint32(len(c)))...)
	info = append(info, c...)
	if hex.EncodeToString(info) != vector["hpke_info_hex"] {
		t.Fatal("HPKE info domain/length changed")
	}
	t2 := digest("xtier/bootstrap/transcript/v1", []byte{1}, frames[0], []byte{2}, frames[1])
	if hexHash(t2) != vector["t2"] {
		t.Fatal("T2 changed")
	}
	r, err := unb64(proof.Response, 32)
	if err != nil {
		t.Fatal(err)
	}
	hr := digest("xtier/bootstrap/recipient-challenge/v1", r)
	if hexHash(hr) != vector["hr"] {
		t.Fatal("challenge commitment changed")
	}
	input, _ := canon(signInput{1, "applicant", proof.Instance, hexHash(t2), hexHash(hr)})
	if string(input) != vector["sign_input"] {
		t.Fatal("purpose signing input changed")
	}
	t3 := digest("xtier/bootstrap/authenticated-transcript/v1", t2[:], []byte{1}, frames[2])
	if hexHash(t3) != vector["t3"] {
		t.Fatal("T3 changed")
	}
	base, _ := canon(result.resultBase)
	if string(base) != vector["result_base"] {
		t.Fatal("ResultBase changed")
	}
	commitment := hexHash(digest("xtier/bootstrap/result/v1", t3[:], []byte{2}, base))
	if commitment != vector["result_commitment"] || result.Commitment != commitment {
		t.Fatal("Result self exclusion changed")
	}
	wrongRole := digest("xtier/bootstrap/transcript/v1", []byte{2}, frames[0], []byte{1}, frames[1])
	if wrongRole == t2 {
		t.Fatal("role tags do not separate transcripts")
	}
}

func TestLiveReceiptCannotBeTransferredBetweenTLSOwners(t *testing.T) {
	_, server, client, _ := sessionConfigs(t)
	entered := make(chan ConsumeCall, 2)
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	server.Consumer = consumeFunc(func(ctx context.Context, call ConsumeCall) (Artifacts, error) {
		entered <- call
		select {
		case <-release:
		case <-ctx.Done():
		}
		return Artifacts{}, ErrReceipt
	})
	owners := make([]*ServerOwner, 2)
	clientResults := make(chan endpointResult, 2)
	serverResults := make([]<-chan endpointResult, 2)
	for i := range owners {
		owner, err := NewServerOwner(server)
		if err != nil {
			t.Fatal(err)
		}
		owners[i] = owner
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := owner.Close(ctx); err != nil {
				t.Error(err)
			}
		})
		raw, done := startAccept(t, owner, client, false)
		serverResults[i] = done
		go func() {
			out, err := RunClient(context.Background(), raw, client)
			clientResults <- endpointResult{out, err}
		}()
	}
	calls := make([]ConsumeCall, 2)
	for i := range calls {
		select {
		case calls[i] = <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("both real TLS proofs did not complete")
		}
	}
	for i, call := range calls {
		other := calls[1-i]
		if call.s.owner == other.s.owner || call.s.tls == other.s.tls || bytes.Equal(call.Evidence(), other.Evidence()) {
			t.Fatal("fixture did not create independent owners/channels")
		}
		if _, _, err := call.ChannelVerifier().Verify(context.Background(), call.Invite(), other.Evidence(), time.Now()); !errors.Is(err, ErrReceipt) {
			t.Fatal("foreign owner evidence authorized")
		}
		binding, lease, err := call.ChannelVerifier().Verify(context.Background(), call.Invite(), call.Evidence(), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if binding.Binding == other.s.binding.Binding {
			t.Fatal("different channels share transcript binding")
		}
		lease.Settle(enrollment.ConsumeRetired)
	}
	unblock()
	for i := range owners {
		if result := takeServer(t, serverResults[i]); result.out.State == "membership-prepared" {
			t.Fatal("negative receipt probe committed")
		}
		select {
		case <-clientResults:
		case <-time.After(time.Second):
			t.Fatal("client did not close")
		}
	}
}

func TestPostCommitArtifactFailureNeverReportsRollback(t *testing.T) {
	for _, mode := range []string{"consumer-error", "bad-artifact", "unchecked-checkpoint"} {
		t.Run(mode, func(t *testing.T) {
			_, server, client, consumer := sessionConfigs(t)
			server.Consumer = consumeFunc(func(ctx context.Context, call ConsumeCall) (Artifacts, error) {
				artifacts, err := consumer.Consume(ctx, call)
				if err != nil {
					return Artifacts{}, err
				}
				switch mode {
				case "consumer-error":
					return Artifacts{}, errors.New("synthetic readback failure after confirmed commit")
				case "bad-artifact":
					artifacts.Membership = []byte("bad")
				case "unchecked-checkpoint":
					artifacts.Checkpoint = []byte("unverified")
				}
				return artifacts, nil
			})
			cr, sr, _ := runPair(t, server, client)
			if sr.out.State != "commit-unknown" || sr.err == nil {
				t.Fatal("committed result labeled as rejected", sr.out.State, sr.err)
			}
			if cr.out.State != "commit-unknown" || cr.out.InviteDigest != client.Invite.Digest() || !isNonce(cr.out.InstanceID, 16) {
				t.Fatal("client lost committed outcome uncertainty", cr.out.State)
			}
			consumer.mu.Lock()
			call := consumer.call
			consumer.mu.Unlock()
			call.s.owner.mu.Lock()
			state := call.s.state
			call.s.owner.mu.Unlock()
			if state != committed {
				t.Fatal("postcommit failure rewound receipt", state)
			}
		})
	}
}
