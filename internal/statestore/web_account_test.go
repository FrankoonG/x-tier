package statestore

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestWebAccountPasswordHashAndExactInput(t *testing.T) {
	password := strings.Repeat("x", 72)
	account, err := NewWebAccount("operator", password)
	if err != nil {
		t.Fatal(err)
	}
	if account.PasswordHash == password || !account.AcceptsPassword(password) {
		t.Fatal("password hash did not preserve exact password")
	}
	for _, invalid := range []string{password + "suffix", " " + password, "short", string([]byte{0xff, 0xfe})} {
		if account.AcceptsPassword(invalid) {
			t.Fatal("out-of-contract password was accepted")
		}
	}
	second, err := NewWebAccount("operator", password)
	if err != nil {
		t.Fatal(err)
	}
	if second.PasswordHash == account.PasswordHash {
		t.Fatal("password salts were reused")
	}
	for _, name := range []string{"", " white", "white space", "界", strings.Repeat("a", 65), "_start"} {
		if ValidateWebAccountInput(name, "valid-password-123") == nil {
			t.Fatal("invalid username accepted")
		}
	}
}

func TestWebAccountSecurePersistenceAndOneTimeEnrollment(t *testing.T) {
	store := openTestStore(t, filepath.Join(canonicalTempDir(t), "account.json"))
	defer store.Close()
	if account, err := store.ReadWebAccount(); err != nil || account != nil {
		t.Fatal("fresh account not unconfigured")
	}
	account, err := NewWebAccount("operator", "initial-password-123")
	if err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wait.Add(1)
		go func() { defer wait.Done(); results <- store.CreateWebAccount(account) }()
	}
	wait.Wait()
	close(results)
	winners := 0
	for result := range results {
		if result == nil {
			winners++
		} else if !errors.Is(result, ErrWebAccountExists) && !errors.Is(result, ErrWebAccountUnavailable) {
			t.Fatal(result)
		}
	}
	if winners != 1 {
		t.Fatalf("enrollment winners=%d", winners)
	}
	stored, err := store.ReadWebAccount()
	if err != nil || stored.Fingerprint() != account.Fingerprint() || !stored.AcceptsPassword("initial-password-123") {
		t.Fatal("account readback failed")
	}
	payload, err := store.Read(WebAccount, webAccountLimit)
	if err != nil || bytes.Contains(payload, []byte("initial-password-123")) {
		t.Fatal("stored account exposed plaintext")
	}
	if err := store.CreateWebAccount(account); !errors.Is(err, ErrWebAccountExists) {
		t.Fatal("enrolled account could be overwritten by setup")
	}
}

func TestWebAccountDamageNeverReopensSetup(t *testing.T) {
	account, err := NewWebAccount("operator", "initial-password-123")
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"missing-account", "missing-marker", "corrupt-account", "corrupt-marker", "duplicate-field", "invalid-hash"} {
		t.Run(scenario, func(t *testing.T) {
			store := openTestStore(t, filepath.Join(canonicalTempDir(t), "account.json"))
			defer store.Close()
			if err := store.CreateWebAccount(account); err != nil {
				t.Fatal(err)
			}
			object := WebAccount
			if strings.Contains(scenario, "marker") {
				object = WebAccountEnrollment
			}
			if strings.HasPrefix(scenario, "missing") {
				path, _ := store.DiagnosticPath(object)
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			} else {
				payload := []byte("invalid")
				if scenario == "duplicate-field" {
					payload, _ = json.Marshal(account)
					payload = append([]byte(`{"username":"duplicate",`), payload[1:]...)
				}
				if scenario == "invalid-hash" {
					clone := *account
					clone.PasswordHash = "$2a$12$" + strings.Repeat("!", 53)
					payload, _ = json.Marshal(clone)
				}
				if err := store.Replace(object, payload); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := store.ReadWebAccount(); !errors.Is(err, ErrWebAccountUnavailable) {
				t.Fatal("damaged account reopened setup")
			}
			if err := store.CreateWebAccount(account); !errors.Is(err, ErrWebAccountUnavailable) {
				t.Fatal("setup replaced damaged enrollment")
			}
			if err := store.ReplaceWebAccount(account); err != nil {
				t.Fatal("explicit local recovery failed")
			}
			if _, err := store.ReadWebAccount(); err != nil {
				t.Fatal("local recovery not readable")
			}
		})
	}
}
