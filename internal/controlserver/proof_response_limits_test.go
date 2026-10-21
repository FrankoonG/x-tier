package controlserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/cli"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

func proofResponseRPC(t *testing.T, execute func(context.Context, []string, io.Writer, io.Writer) cli.ExecutionResult) (*Server, string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "control-token")
	token, err := controlapi.CreateToken(path)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{ctx: context.Background(), configPath: "synthetic-proof-fixture", tokenPath: path, authEpoch: strings.Repeat("a", 64), now: time.Now, challengeTTL: challengeTTL, challengeMax: challengeReplayCapacity, usedChallenges: map[string]time.Time{}, execute: execute}
	mux := http.NewServeMux()
	mux.HandleFunc(controlapi.ChallengePath, server.handleChallenge)
	mux.HandleFunc(controlapi.CommandPath, server.authenticated(maxRequestBodyBytes, server.handleCommand))
	httpServer := httptest.NewServer(mux)
	t.Cleanup(httpServer.Close)
	return server, httpServer.URL, token
}

func proofResponseRequest() controlapi.Request {
	return controlapi.Request{Args: []string{"local", "book", "governance", "proof-export", strings.Repeat("b", 64)}, JSON: true, Revision: -1, RequestID: strings.Repeat("c", 32)}
}

func TestAdmissionReadbackMaximumArtifactsCrossRPCWithDedicatedCap(t *testing.T) {
	output, err := json.MarshalIndent(bookstore.AdmissionReadback{
		BookID: strings.Repeat("b", 64), InviteID: strings.Repeat("a", 32), RequestID: strings.Repeat("c", 32),
		MembershipWireBase64URL: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{'m'}, 16<<10)),
		ProofWireBase64URL:      base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{'p'}, 64<<10)),
		InviteWireBase64URL:     base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{'i'}, 16<<10)), PreparedAt: 1,
	}, "", "  ")
	if err != nil || len(output) <= maxCommandOutputBytes {
		t.Fatal("invalid maximum readback fixture", err)
	}
	_, address, token := proofResponseRPC(t, func(_ context.Context, _ []string, stdout, stderr io.Writer) cli.ExecutionResult {
		_, _ = stdout.Write(output)
		return cli.ExecutionResult{}
	})
	req := proofResponseRequest()
	req.Args = []string{"local", "book", "invite", "result", strings.Repeat("b", 64), strings.Repeat("a", 32)}
	response, err := controlapi.ExecuteToken(address, token, req)
	if err != nil || response.ExitCode != 0 || response.Stdout != string(output) {
		t.Fatal("bounded readback altered or rejected", response.ExitCode, err)
	}
	for _, malformed := range [][]string{
		append(append([]string(nil), req.Args...), "extra"),
		{"local", "book", "invite", "show", req.Args[4], req.Args[5]},
		{"local", "book", "invite", "result", req.Args[4], strings.Repeat("g", 32)},
		{"local", "book", "invite", "result", req.Args[4], strings.ToUpper(req.Args[5])},
	} {
		if commandStdoutLimit(malformed) != maxCommandOutputBytes {
			t.Fatal("unrelated command received readback cap", malformed)
		}
	}
}

func TestProofExportLargeExactWireCrossesAuthenticatedRPC(t *testing.T) {
	for _, size := range []int{129 << 10, bookstore.MaxInitialCheckpointProofBytes} {
		t.Run(stringSizeLabel(size), func(t *testing.T) {
			// Public synthetic payload exercises transport size, not proof trust.
			raw := bytes.Repeat([]byte{'p'}, size)
			output, err := json.MarshalIndent(map[string]any{"ok": true, "proof_wire_base64url": base64.RawURLEncoding.EncodeToString(raw)}, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			_, address, token := proofResponseRPC(t, func(_ context.Context, _ []string, stdout, stderr io.Writer) cli.ExecutionResult {
				_, err := stdout.Write(output)
				if err != nil {
					t.Error(err)
				}
				return cli.ExecutionResult{}
			})
			response, err := controlapi.ExecuteToken(address, token, proofResponseRequest())
			if err != nil || response.ExitCode != 0 || response.Stdout != string(output) {
				t.Fatalf("exact public proof transport failed: input=%d output=%d exit=%d stderr=%q err=%v", size, len(response.Stdout), response.ExitCode, response.Stderr, err)
			}
			var decoded struct {
				Wire string `json:"proof_wire_base64url"`
			}
			if err := json.Unmarshal([]byte(response.Stdout), &decoded); err != nil {
				t.Fatal(err)
			}
			proof, err := base64.RawURLEncoding.DecodeString(decoded.Wire)
			if err != nil || !bytes.Equal(proof, raw) {
				t.Fatal("RPC changed exact public proof bytes", err)
			}
		})
	}
}

func stringSizeLabel(size int) string {
	if size == bookstore.MaxInitialCheckpointProofBytes {
		return "maximum-2MiB-proof"
	}
	return "above-128KiB"
}

func TestProofExportOutputLimitsRemainBoundedOverRPC(t *testing.T) {
	for _, test := range []struct {
		name           string
		stdout, stderr int
		wantOK         bool
	}{
		{"exact-stdout-limit", 3 << 20, 0, true},
		{"stdout-over-limit", (3 << 20) + 1, 0, false},
		{"stderr-retains-small-limit", 0, (128 << 10) + 1, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, address, token := proofResponseRPC(t, func(_ context.Context, _ []string, stdout, stderr io.Writer) cli.ExecutionResult {
				_, _ = stdout.Write(bytes.Repeat([]byte{'x'}, test.stdout))
				_, _ = stdout.Write(nil)
				_, _ = stderr.Write(bytes.Repeat([]byte{'e'}, test.stderr))
				return cli.ExecutionResult{}
			})
			response, err := controlapi.ExecuteToken(address, token, proofResponseRequest())
			if err != nil {
				t.Fatal(err)
			}
			if test.wantOK {
				if response.ExitCode != 0 || len(response.Stdout) != test.stdout {
					t.Fatal("exact stdout cap rejected", response.ExitCode, len(response.Stdout))
				}
			} else if response.ExitCode == 0 || !strings.Contains(response.Stdout, "control.command_output_too_large") {
				t.Fatal("output overflow was not rejected", response.ExitCode, len(response.Stdout))
			}
		})
	}
}

func TestProofExportAllowanceRequiresExactReadonlyCommand(t *testing.T) {
	good := proofResponseRequest().Args
	for _, args := range [][]string{
		{"local", "book", "governance", "export", good[4]},
		{"local", "book", "governance", "proof-check", good[4]},
		{"local", "book", "governance", "proof-export-extra", good[4]},
		{"local", "book", "governance", "proof-export"},
		append(append([]string(nil), good...), "extra"),
		append([]string{"prefix"}, good...),
		{"local", "book", "governance", "proof-export", strings.ToUpper(good[4])},
		{"local", "book", "governance", "proof-export", strings.Repeat("b", 63)},
		{"local", "book", "governance", "proof-export", strings.Repeat("g", 64)},
		{"local", "book", "governance", "proof-export", good[4] + "\n"},
		{"config", "show"}, nil,
	} {
		t.Run(fmt.Sprint(args), func(t *testing.T) {
			server := &Server{execute: func(_ context.Context, _ []string, stdout, stderr io.Writer) cli.ExecutionResult {
				_, _ = stdout.Write(bytes.Repeat([]byte{'x'}, maxCommandOutputBytes+1))
				return cli.ExecutionResult{}
			}}
			response := server.executeCLICommand(context.Background(), controlapi.Request{Args: args, JSON: true})
			if response.ExitCode == 0 || !strings.Contains(response.Stdout, "control.command_output_too_large") {
				t.Fatal("malformed/unrelated command acquired proof-sized output quota")
			}
		})
	}
}

func TestBoundedCommandOutputCannotBypassWriteWithPromotedBufferMethods(t *testing.T) {
	for _, method := range []string{"write-string", "copy"} {
		t.Run(method, func(t *testing.T) {
			server := &Server{execute: func(_ context.Context, _ []string, stdout, stderr io.Writer) cli.ExecutionResult {
				payload := strings.Repeat("x", maxCommandOutputBytes+1)
				if method == "write-string" {
					_, _ = io.WriteString(stdout, payload)
				} else {
					_, _ = io.Copy(stdout, strings.NewReader(payload))
				}
				return cli.ExecutionResult{}
			}}
			response := server.executeCLICommand(context.Background(), controlapi.Request{Args: []string{"config", "show"}, JSON: true})
			if response.ExitCode == 0 || !strings.Contains(response.Stdout, "control.command_output_too_large") {
				t.Fatal("an alternate io.Writer path bypassed the ordinary command cap")
			}
		})
	}
}

func TestAuthenticatedServerAndClientShareResponseHardLimit(t *testing.T) {
	for _, size := range []int{controlapi.MaxResponseBytes, controlapi.MaxResponseBytes + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			server, _, token := proofResponseRPC(t, nil)
			mux := http.NewServeMux()
			mux.HandleFunc(controlapi.ChallengePath, server.handleChallenge)
			mux.HandleFunc(controlapi.CommandPath, server.authenticated(maxRequestBodyBytes, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(bytes.Repeat([]byte{'p'}, size)) }))
			endpoint := httptest.NewServer(mux)
			defer endpoint.Close()
			status, body, err := controlapi.AuthenticatedRequestTokenContext(context.Background(), endpoint.URL, token, http.MethodPost, controlapi.CommandPath, []byte(`{}`))
			if err != nil {
				t.Fatal("bounded signed response did not verify at client", err)
			}
			if size == controlapi.MaxResponseBytes {
				if status != http.StatusOK || len(body) != size {
					t.Fatal("shared hard-limit boundary disagrees", status, len(body))
				}
			} else if status != http.StatusInternalServerError || string(body) != "control.response_too_large\n" {
				t.Fatal("server signed an oversized response instead of its bounded error", status, len(body))
			}
		})
	}
}
