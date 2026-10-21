package cli

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/circuit"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/nodesession"
)

func localRouteManifest(g globals, args []string, out io.Writer) error {
	bad := func() error {
		return commandError{"route.manifest_arguments", errors.New("use local route manifest <id> --path <lane-id> --network tcp|udp [--hop-index <n>]")}
	}
	if len(args) < 1 || g.stateStore == nil || g.dryRun {
		return bad()
	}
	flags := flag.NewFlagSet("route manifest", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	lane := flags.String("path", "", "")
	network := flags.String("network", "", "")
	index := flags.Int("hop-index", 0, "")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *lane == "" || (*network != "tcp" && *network != "udp") {
		return bad()
	}
	cfg, err := loadConfig(g)
	if err != nil {
		return err
	}
	intent, _, err := configstore.ResolveRouteIntent(cfg, args[0])
	if err != nil {
		return err
	}
	if g.revision >= 0 && cfg.Revision != g.revision {
		return bad()
	}
	if intent.Version != configstore.RouteIntentPathsVersion {
		return bad()
	}
	var path configstore.RoutePath
	for _, p := range intent.Paths {
		if p.ID == *lane {
			path = p
		}
	}
	if len(path.Hops) == 0 || *index < 0 || *index >= len(path.Hops) {
		return bad()
	}
	enabled := false
	for _, n := range intent.Networks {
		enabled = enabled || n == *network
	}
	if !enabled {
		return bad()
	}
	peer, _, ok := configstore.FindPeer(cfg.Peers, path.Hops[0].NodeID)
	if !ok {
		return bad()
	}
	book := ""
	for _, b := range cfg.NodeSecurity {
		if b.PeerName == peer.Name && b.Enabled {
			book = b.BookID
		}
	}
	if book == "" {
		return bad()
	}
	root, err := identity.LoadStore(g.stateStore)
	if err != nil {
		return err
	}
	manager, err := bookstore.NewManager(g.stateStore, root)
	if err != nil {
		return err
	}
	authority, err := manager.NodeSessionAuthority(g.ctx, book)
	if err != nil {
		return err
	}
	cp, ok := authority.CurrentCheckpoint()
	if !ok {
		return circuit.ErrManifest
	}
	now := time.Now().UTC()
	until, err := authority.RouteManifestDeadline(now)
	if err != nil {
		return err
	}
	request, err := nodesession.NewRequestBinding(nodesession.ExpectedBinding{})
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(intent)
	sum := sha256.Sum256(append([]byte("xtier/route-manual-manifest/v1\x00"), raw...))
	endpoint := "stream"
	if *network == "udp" {
		endpoint = "packet"
	}
	m := circuit.Manifest{Version: 1, BookID: book, Origin: root.NodeID(), Path: path, Endpoint: endpoint, Service: "rendr", Checkpoint: cp.Digest, Descriptor: hex.EncodeToString(sum[:]), RequestID: request.RequestID, Nonce: request.Nonce, IssuedAt: uint64(now.Unix()), Deadline: uint64(until.Unix())}
	payload, err := m.Bytes()
	if err != nil {
		return err
	}
	signed, err := authority.SignRouteManifest(payload, until, now)
	if err != nil {
		return err
	}
	envelope := circuit.Envelope{Mode: "relay-v1", Index: *index, Manifest: m, Signed: signed}
	wire, _ := json.Marshal(envelope)
	sum = sha256.Sum256(append([]byte("xtier/circuit-manifest/v1\x00"), signed...))
	return writeOutput(g, out, map[string]any{"ok": true, "envelope": envelope, "wire_base64url": base64.RawURLEncoding.EncodeToString(wire), "manifest_digest": hex.EncodeToString(sum[:]), "expires_at": until})
}
