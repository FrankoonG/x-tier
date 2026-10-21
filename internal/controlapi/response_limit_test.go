package controlapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAuthenticatedClientBoundsEvenCorrectlySignedResponse(t *testing.T) {
	for _, variant := range []string{"maximum", "over-limit", "tampered-large"} {
		t.Run(variant, func(t *testing.T) {
			token := strings.Repeat("a", 64)
			challenge, err := SignChallenge(token, strings.Repeat("b", 64), time.Now().Add(30*time.Second))
			if err != nil {
				t.Fatal(err)
			}
			size := MaxResponseBytes
			if variant == "over-limit" {
				size++
			}
			payload := bytes.Repeat([]byte{'x'}, size)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == ChallengePath {
					_ = json.NewEncoder(w).Encode(challenge)
					return
				}
				body, _ := io.ReadAll(r.Body)
				if !VerifyRequestAuthentication(r, token, challenge, body) {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				if err := SignResponse(w.Header(), token, r, body, http.StatusOK, payload); err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				if variant == "tampered-large" {
					changed := bytes.Clone(payload)
					changed[len(changed)-1] ^= 1
					_, _ = w.Write(changed)
				} else {
					_, _ = w.Write(payload)
				}
			}))
			defer server.Close()
			status, body, err := AuthenticatedRequestTokenContext(context.Background(), server.URL, token, http.MethodPost, CommandPath, []byte(`{}`))
			switch variant {
			case "maximum":
				if err != nil || status != http.StatusOK || !bytes.Equal(body, payload) {
					t.Fatal("maximum authenticated response failed", status, len(body), err)
				}
			case "over-limit":
				if err == nil || !strings.Contains(err.Error(), "control.response_too_large") || len(body) != 0 {
					t.Fatal("signed oversized response bypassed client hard cap", len(body), err)
				}
			case "tampered-large":
				if err == nil || !strings.Contains(err.Error(), "control.response_auth_invalid") || len(body) != 0 {
					t.Fatal("large response skipped authentication", len(body), err)
				}
			}
		})
	}
}

func TestProofResponseAllowanceDoesNotExpandRequestLimit(t *testing.T) {
	if MaxResponseBytes != 4<<20 || maxRequestBytes != 1<<20 {
		t.Fatal("transport limits changed outside the bounded response contract")
	}
	_, _, err := AuthenticatedRequestTokenContext(context.Background(), "127.0.0.1:1", strings.Repeat("a", 64), http.MethodPost, CommandPath, bytes.Repeat([]byte{'x'}, (1<<20)+1))
	if err == nil || !strings.Contains(err.Error(), "control.request_too_large") {
		t.Fatal("oversized request reached the transport", err)
	}
}
