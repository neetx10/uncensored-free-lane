package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Role string

const (
	Viewer   Role = "viewer"
	Operator Role = "operator"
	Admin    Role = "admin"
)

func (r Role) rank() int { return slices.Index([]Role{Viewer, Operator, Admin}, r) }

// Allows reports whether r may do something that needs min.
func (r Role) Allows(min Role) bool { return r.rank() >= 0 && r.rank() >= min.rank() }

type User struct {
	Role Role   `json:"role"`
	Hash string `json:"hash"`
}

type Agent struct {
	KeyHash     string    `json:"key_hash"`
	Paused      string    `json:"paused,omitempty"` // reason; empty means active
	HourlyLimit int       `json:"hourly_limit,omitempty"`
	Created     time.Time `json:"created"`
}

type ProviderKey struct {
	ID          string    `json:"id"`
	Provider    string    `json:"provider"`
	Label       string    `json:"label"`
	Last4       string    `json:"last4"`
	Cipher      []byte    `json:"cipher"`
	ProxyHost   string    `json:"proxy_host,omitempty"`   // redacted scheme://host:port for display
	ProxyCipher []byte    `json:"proxy_cipher,omitempty"` // encrypted full proxy URL
	Added       time.Time `json:"added"`
}

// State is everything that changes rarely. It is replaced, never modified, once
// published, so readers need no lock.
type State struct {
	Users        map[string]User    `json:"users"`
	Agents       map[string]Agent   `json:"agents"`
	ProviderKeys []ProviderKey      `json:"provider_keys"`
	Active       map[string]string  `json:"active_keys"` // provider -> key ID
	Rotate       map[string]bool    `json:"rotate_keys"` // provider -> use all its keys in turn
	Disabled     map[string]bool    `json:"disabled_models"`
	Order        []string           `json:"model_order"`
	SpendStop    map[string]string  `json:"spend_stop"` // provider -> reason
	Balances     map[string]float64 `json:"balances"`   // key ID -> account balance last seen
	// SpendResume holds, by key ID, the balance that undoes a stop the balance
	// watch made. A stop without one waits for an admin.
	SpendResume map[string]float64 `json:"spend_resume"`
}

type Store struct {
	path, lockPath string

	mu    sync.Mutex
	cache *State
	mtime time.Time
	size  int64
}

func NewStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{path: filepath.Join(dir, "state.json"), lockPath: filepath.Join(dir, "state.lock")}
	_, err := s.View()
	return s, err
}

func readState(path string) (*State, error) {
	st := &State{}
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if err := json.Unmarshal(b, st); err != nil {
			return nil, fmt.Errorf("%s is damaged: %w", path, err)
		}
	}
	if st.Users == nil {
		st.Users = map[string]User{}
	}
	if st.Agents == nil {
		st.Agents = map[string]Agent{}
	}
	if st.Active == nil {
		st.Active = map[string]string{}
	}
	if st.Rotate == nil {
		st.Rotate = map[string]bool{}
	}
	if st.SpendStop == nil {
		st.SpendStop = map[string]string{}
	}
	if st.Balances == nil {
		st.Balances = map[string]float64{}
	}
	if st.SpendResume == nil {
		st.SpendResume = map[string]float64{}
	}
	if st.Disabled == nil {
		st.Disabled = map[string]bool{}
	}
	return st, nil
}

// View returns the current state, reloading it if another process (the CLI)
// changed the file. The result must not be modified.
func (s *Store) View() (*State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.view()
}

func (s *Store) view() (*State, error) {
	var mtime time.Time
	var size int64
	if fi, err := os.Stat(s.path); err == nil {
		mtime, size = fi.ModTime(), fi.Size()
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if s.cache != nil && mtime.Equal(s.mtime) && size == s.size {
		return s.cache, nil
	}
	st, err := readState(s.path)
	if err != nil {
		return nil, err
	}
	s.cache, s.mtime, s.size = st, mtime, size
	return st, nil
}

// Update changes the state under a file lock and saves it atomically.
func (s *Store) Update(change func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := os.OpenFile(s.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	st, err := readState(s.path)
	if err != nil {
		return err
	}
	if err := change(st); err != nil {
		return err
	}
	if err := writeJSONFile(s.path, st); err != nil {
		return err
	}
	s.cache = nil
	_, err = s.view()
	return err
}

func writeJSONFile(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// --- secrets ---

var nameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// hashToken is for high-entropy random tokens only, not passwords.
func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

// Vault encrypts provider keys with the master key.
type Vault struct{ aead cipher.AEAD }

func NewVault(master string) (*Vault, error) {
	master = strings.TrimSpace(master)
	key, err := hex.DecodeString(master)
	if err != nil {
		key, err = base64.StdEncoding.DecodeString(master)
	}
	if err != nil || len(key) != 32 {
		return nil, errors.New("the master key must be 32 bytes in hex or base64 (create one with: freelane genkey)")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return &Vault{aead}, nil
}

// Seal and Open bind the ciphertext to its ID, so entries cannot be swapped.
func (v *Vault) Seal(id, secret string) []byte {
	return v.aead.Seal(nil, nil, []byte(secret), []byte(id))
}

func (v *Vault) Open(id string, sealed []byte) (string, error) {
	b, err := v.aead.Open(nil, nil, sealed, []byte(id))
	if err != nil {
		return "", errors.New("cannot decrypt the provider key or proxy: is the master key correct?")
	}
	return string(b), nil
}

// --- passwords ---

// PBKDF2 needs almost no memory, unlike argon2.
var pbkdf2Iterations = 600_000

const minPasswordLen = 12

// One hash at a time, so login attempts cannot take over the CPU.
var hashSlot = make(chan struct{}, 1)

func derive(password string, salt []byte, iterations int) ([]byte, error) {
	hashSlot <- struct{}{}
	defer func() { <-hashSlot }()
	return pbkdf2.Key(sha256.New, password, salt, iterations, 32)
}

func HashPassword(password string) (string, error) {
	if len(password) < minPasswordLen {
		return "", fmt.Errorf("the password needs at least %d characters", minPasswordLen)
	}
	if len(password) > 256 {
		return "", errors.New("the password is too long")
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := derive(password, salt, pbkdf2Iterations)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%x$%x", pbkdf2Iterations, salt, key), nil
}

func CheckPassword(hash, password string) bool {
	p := strings.Split(hash, "$")
	if len(p) != 4 || len(password) > 256 {
		return false
	}
	iterations, err1 := strconv.Atoi(p[1])
	salt, err2 := hex.DecodeString(p[2])
	want, err3 := hex.DecodeString(p[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	got, err := derive(password, salt, iterations)
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}
