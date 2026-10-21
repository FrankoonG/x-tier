package statestore

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"regexp"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

const WebPasswordCost = 12
const webAccountLimit = 4096
const webAccountEnrollment = "xtier-web-account-enrolled-v1\n"

var ErrWebAccountInvalid = errors.New("web account is invalid")
var ErrWebAccountUnavailable = errors.New("web account is unavailable")
var ErrWebAccountExists = errors.New("web account is already configured")
var webUsername = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$`)
var webPasswordHash = regexp.MustCompile(`^\$2a\$12\$[./A-Za-z0-9]{53}$`)

// WebAccountRecord never leaves the private store or the authentication layer.
type WebAccountRecord struct {
	Version      int    `json:"version"`
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
}

func ValidateWebAccountInput(username, password string) error {
	if !webUsername.MatchString(username) || !utf8.ValidString(password) || len(password) < 12 || len(password) > 72 {
		return ErrWebAccountInvalid
	}
	return nil
}

func NewWebAccount(username, password string) (*WebAccountRecord, error) {
	if err := ValidateWebAccountInput(username, password); err != nil {
		return nil, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), WebPasswordCost)
	if err != nil {
		return nil, ErrWebAccountUnavailable
	}
	return &WebAccountRecord{Version: 1, Username: username, PasswordHash: string(hash)}, nil
}

func (account *WebAccountRecord) Fingerprint() [sha256.Size]byte {
	payload, _ := json.Marshal(account)
	return sha256.Sum256(payload)
}

func (account *WebAccountRecord) AcceptsPassword(password string) bool {
	if !utf8.ValidString(password) || len(password) < 12 || len(password) > 72 {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(account.PasswordHash), []byte(password)) == nil
}

func validateWebAccount(account *WebAccountRecord) error {
	if account == nil || account.Version != 1 || !webUsername.MatchString(account.Username) {
		return ErrWebAccountInvalid
	}
	cost, err := bcrypt.Cost([]byte(account.PasswordHash))
	if err != nil || cost != WebPasswordCost || !webPasswordHash.MatchString(account.PasswordHash) {
		return ErrWebAccountInvalid
	}
	return nil
}

// Missing account data after enrollment is damage, never a new setup window.
func (s *Store) ReadWebAccount() (*WebAccountRecord, error) {
	marker, markerErr := s.Read(WebAccountEnrollment, int64(len(webAccountEnrollment)))
	payload, accountErr := s.Read(WebAccount, webAccountLimit)
	if errors.Is(markerErr, fs.ErrNotExist) && errors.Is(accountErr, fs.ErrNotExist) {
		return nil, nil
	}
	if markerErr != nil || accountErr != nil || string(marker) != webAccountEnrollment {
		return nil, ErrWebAccountUnavailable
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, ErrWebAccountUnavailable
	}
	fields := map[string]json.RawMessage{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, ErrWebAccountUnavailable
		}
		key, ok := token.(string)
		if !ok || (key != "version" && key != "username" && key != "password_hash") || fields[key] != nil {
			return nil, ErrWebAccountUnavailable
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, ErrWebAccountUnavailable
		}
		fields[key] = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || len(fields) != 3 {
		return nil, ErrWebAccountUnavailable
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, ErrWebAccountUnavailable
	}
	var account WebAccountRecord
	if err := json.Unmarshal(payload, &account); err != nil {
		return nil, ErrWebAccountUnavailable
	}
	if validateWebAccount(&account) != nil {
		return nil, ErrWebAccountUnavailable
	}
	return &account, nil
}

// The exclusive enrollment marker is the cross-process one-time claim. A
// failure after claiming stays closed and requires explicit local recovery.
func (s *Store) CreateWebAccount(account *WebAccountRecord) error {
	if err := validateWebAccount(account); err != nil {
		return err
	}
	if current, err := s.ReadWebAccount(); err != nil {
		return err
	} else if current != nil {
		return ErrWebAccountExists
	}
	if err := s.CreateExclusive(WebAccountEnrollment, []byte(webAccountEnrollment)); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return ErrWebAccountExists
		}
		return errors.Join(ErrWebAccountUnavailable, err)
	}
	payload, _ := json.Marshal(account)
	if err := s.CreateExclusive(WebAccount, payload); err != nil {
		return errors.Join(ErrWebAccountUnavailable, err)
	}
	return nil
}

// ReplaceWebAccount is used only after current-password authentication or by
// the explicit offline CLI recovery holding the daemon's maintenance lease.
func (s *Store) ReplaceWebAccount(account *WebAccountRecord) error {
	if err := validateWebAccount(account); err != nil {
		return err
	}
	if err := s.Replace(WebAccountEnrollment, []byte(webAccountEnrollment)); err != nil {
		return errors.Join(ErrWebAccountUnavailable, err)
	}
	payload, _ := json.Marshal(account)
	if err := s.Replace(WebAccount, payload); err != nil {
		return errors.Join(ErrWebAccountUnavailable, err)
	}
	return nil
}
