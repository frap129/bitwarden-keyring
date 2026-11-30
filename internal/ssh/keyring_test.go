package ssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	cryptossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/joe/bitwarden-keyring/internal/bitwarden"
)

// mockBitwardenClient implements BitwardenClient for testing
type mockBitwardenClient struct {
	mu          sync.Mutex
	items       []bitwarden.Item
	locked      bool
	createCalls int
	listCalls   int
}

type refreshErrorBitwardenClient struct {
	t         *testing.T
	listErr   error
	listCalls atomic.Int64
}

func (c *refreshErrorBitwardenClient) ListItems(context.Context) ([]bitwarden.Item, error) {
	c.listCalls.Add(1)
	return nil, c.listErr
}

func (c *refreshErrorBitwardenClient) CreateItem(context.Context, bitwarden.CreateItemRequest) (*bitwarden.Item, error) {
	c.t.Error("unexpected CreateItem call")
	return nil, errors.New("unexpected CreateItem call")
}

func (c *refreshErrorBitwardenClient) IsLocked(context.Context) (bool, error) {
	return false, nil
}

func (c *refreshErrorBitwardenClient) Lock(context.Context) error {
	c.t.Error("unexpected Lock call")
	return errors.New("unexpected Lock call")
}

func (c *refreshErrorBitwardenClient) Unlock(context.Context, string) (string, error) {
	c.t.Error("unexpected Unlock call")
	return "", errors.New("unexpected Unlock call")
}

func (m *mockBitwardenClient) ListItems(ctx context.Context) ([]bitwarden.Item, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.listCalls++
	if m.locked {
		return nil, bitwarden.ErrVaultLocked
	}
	return slices.Clone(m.items), nil
}

func (m *mockBitwardenClient) IsLocked(ctx context.Context) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.locked, nil
}

func (m *mockBitwardenClient) Lock(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.locked = true
	return nil
}

func (m *mockBitwardenClient) Unlock(ctx context.Context, password string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.locked = false
	return "session", nil
}

func (m *mockBitwardenClient) CreateItem(ctx context.Context, req bitwarden.CreateItemRequest) (*bitwarden.Item, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.locked {
		return nil, bitwarden.ErrVaultLocked
	}
	m.createCalls++
	item := &bitwarden.Item{
		ID:     "new-item-id",
		Name:   req.Name,
		Type:   req.Type,
		SSHKey: req.SSHKey,
	}
	m.items = append(m.items, *item)
	return item, nil
}

func (m *mockBitwardenClient) setLocked(locked bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.locked = locked
}

// testableKeyring wraps Keyring for testing with a mock client
type testableKeyring struct {
	*Keyring
	mock *mockBitwardenClient
}

func newTestableKeyring(items []bitwarden.Item, locked bool) *testableKeyring {
	mock := &mockBitwardenClient{
		items:  items,
		locked: locked,
	}
	return &testableKeyring{
		Keyring: NewKeyring(mock),
		mock:    mock,
	}
}

func sshKeyItemFromPrivateKey(t *testing.T, id string, privateKey any) (bitwarden.Item, cryptossh.PublicKey) {
	t.Helper()
	signer, err := cryptossh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatalf("NewSignerFromKey() error = %v", err)
	}
	privatePEM, err := marshalPrivateKeyOpenSSH(privateKey, id)
	if err != nil {
		t.Fatalf("marshalPrivateKeyOpenSSH() error = %v", err)
	}
	return bitwarden.Item{
		ID:   id,
		Name: id,
		Type: bitwarden.ItemTypeSSHKey,
		SSHKey: &bitwarden.SSHKey{
			PrivateKey:     string(privatePEM),
			PublicKey:      formatAuthorizedKey(signer.PublicKey(), id),
			KeyFingerprint: cryptossh.FingerprintSHA256(signer.PublicKey()),
		},
	}, signer.PublicKey()
}

func newED25519KeyItem(t *testing.T, id string) (bitwarden.Item, cryptossh.PublicKey) {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	return sshKeyItemFromPrivateKey(t, id, privateKey)
}

func containsKey(keys []*agent.Key, pub cryptossh.PublicKey) bool {
	return slices.ContainsFunc(keys, func(k *agent.Key) bool { return bytes.Equal(k.Blob, pub.Marshal()) })
}

func TestKeyring_List_EmptyVault(t *testing.T) {
	tk := newTestableKeyring([]bitwarden.Item{}, false)

	keys, err := tk.List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}

	if len(keys) != 0 {
		t.Errorf("Expected 0 keys, got %d", len(keys))
	}
}

func TestKeyring_List_WithKeys(t *testing.T) {
	items := []bitwarden.Item{
		{
			ID:   "key1",
			Name: "Test Key 1",
			Type: bitwarden.ItemTypeSSHKey,
			SSHKey: &bitwarden.SSHKey{
				PrivateKey:     testED25519PrivateKey,
				PublicKey:      testED25519PublicKey,
				KeyFingerprint: "SHA256:test1",
			},
		},
		{
			ID:   "login1",
			Name: "Test Login",
			Type: bitwarden.ItemTypeLogin,
		},
	}

	tk := newTestableKeyring(items, false)

	keys, err := tk.List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}

	// Should only have 1 SSH key, not the login item
	if len(keys) != 1 {
		t.Fatalf("Expected 1 key, got %d", len(keys))
	}

	if keys[0].Comment != "Test Key 1" {
		t.Errorf("Expected key comment 'Test Key 1', got '%s'", keys[0].Comment)
	}
}

func TestKeyring_Add(t *testing.T) {
	tk := newTestableKeyring([]bitwarden.Item{}, false)

	// Generate a test key
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	// Add a key
	err = tk.Add(agent.AddedKey{
		PrivateKey: priv,
		Comment:    "test-key",
	})
	if err != nil {
		t.Fatalf("Add() error = %v", err)
	}

	// Verify CreateItem was called
	if tk.mock.createCalls != 1 {
		t.Errorf("Expected 1 CreateItem call, got %d", tk.mock.createCalls)
	}

	// Verify the item was added to mock
	if len(tk.mock.items) != 1 {
		t.Errorf("Expected 1 item in mock, got %d", len(tk.mock.items))
	}

	if tk.mock.items[0].Name != "test-key" {
		t.Errorf("Expected item name 'test-key', got '%s'", tk.mock.items[0].Name)
	}
}

func TestKeyring_Add_Duplicate(t *testing.T) {
	// Generate a key that we'll treat as already existing
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	// Create a signer to get the fingerprint
	signer, err := cryptossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("failed to create signer: %v", err)
	}

	// Marshal the private key for the mock item
	privPEM, err := marshalPrivateKeyOpenSSH(priv, "existing-key")
	if err != nil {
		t.Fatalf("failed to marshal private key: %v", err)
	}

	pubKey := signer.PublicKey()
	fingerprint := cryptossh.FingerprintSHA256(pubKey)

	// Start with an existing key in the vault
	items := []bitwarden.Item{
		{
			ID:   "key1",
			Name: "Existing Key",
			Type: bitwarden.ItemTypeSSHKey,
			SSHKey: &bitwarden.SSHKey{
				PrivateKey:     string(privPEM),
				PublicKey:      formatAuthorizedKey(pubKey, "existing-key"),
				KeyFingerprint: fingerprint,
			},
		},
	}

	tk := newTestableKeyring(items, false)

	// Try to add the same key again (using the raw ed25519 private key)
	err = tk.Add(agent.AddedKey{
		PrivateKey: priv,
		Comment:    "duplicate-key",
	})
	if err != nil {
		t.Fatalf("Add() error = %v, expected idempotent success", err)
	}

	// Verify CreateItem was NOT called (key already exists)
	if tk.mock.createCalls != 0 {
		t.Errorf("Expected 0 CreateItem calls for duplicate, got %d", tk.mock.createCalls)
	}
}

func TestKeyring_Add_VaultLocked(t *testing.T) {
	tk := newTestableKeyring([]bitwarden.Item{}, true) // locked = true

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	err = tk.Add(agent.AddedKey{
		PrivateKey: priv,
		Comment:    "test-key",
	})
	if !errors.Is(err, bitwarden.ErrVaultLocked) {
		t.Errorf("Add() error = %v, want error containing %v", err, bitwarden.ErrVaultLocked)
	}

	// Verify CreateItem was not called
	if tk.mock.createCalls != 0 {
		t.Errorf("Expected 0 CreateItem calls, got %d", tk.mock.createCalls)
	}
}

func TestKeyring_Add_NilKey(t *testing.T) {
	tk := newTestableKeyring([]bitwarden.Item{}, false)

	err := tk.Add(agent.AddedKey{})
	if err == nil {
		t.Error("Add() with nil key should return error")
	}
}

func TestKeyring_Remove_NotFound(t *testing.T) {
	tk := newTestableKeyring([]bitwarden.Item{}, false)

	// Generate a random key that doesn't exist in the vault
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	signer, err := cryptossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("failed to create signer: %v", err)
	}

	err = tk.Remove(signer.PublicKey())
	if err != ErrKeyNotFound {
		t.Errorf("Remove() error = %v, want %v", err, ErrKeyNotFound)
	}
}

func TestKeyring_Remove_VaultLocked(t *testing.T) {
	tk := newTestableKeyring([]bitwarden.Item{}, true) // locked = true

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	signer, err := cryptossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("failed to create signer: %v", err)
	}

	err = tk.Remove(signer.PublicKey())
	if !errors.Is(err, bitwarden.ErrVaultLocked) {
		t.Errorf("Remove() error = %v, want error containing %v", err, bitwarden.ErrVaultLocked)
	}
}

func TestKeyring_RemoveAll_NotSupported(t *testing.T) {
	tk := newTestableKeyring([]bitwarden.Item{}, false)

	// RemoveAll should return ErrRemoveAllNotSupported
	err := tk.RemoveAll()
	if err != ErrRemoveAllNotSupported {
		t.Errorf("RemoveAll() error = %v, want %v", err, ErrRemoveAllNotSupported)
	}
}

func TestKeyring_Extension(t *testing.T) {
	tk := newTestableKeyring([]bitwarden.Item{}, false)

	_, err := tk.Extension("test", nil)
	if err != agent.ErrExtensionUnsupported {
		t.Errorf("Extension() error = %v, want %v", err, agent.ErrExtensionUnsupported)
	}
}

func TestKeyring_RefreshConsumersPreserveUnlockErrorIdentity(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	signer, err := cryptossh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatalf("NewSignerFromKey() error = %v", err)
	}

	consumers := []struct {
		name string
		call func(*Keyring) error
	}{
		{name: "List", call: func(k *Keyring) error { _, err := k.List(); return err }},
		{name: "Signers", call: func(k *Keyring) error { _, err := k.Signers(); return err }},
		{name: "Sign", call: func(k *Keyring) error { _, err := k.Sign(signer.PublicKey(), []byte("data")); return err }},
		{name: "Add", call: func(k *Keyring) error {
			return k.Add(agent.AddedKey{PrivateKey: privateKey, Comment: "test-key"})
		}},
		{name: "Remove", call: func(k *Keyring) error { return k.Remove(signer.PublicKey()) }},
		{name: "Unlock", call: func(k *Keyring) error { return k.Unlock(nil) }},
	}
	errorsToPreserve := []struct {
		name string
		err  error
	}{
		{name: "user_cancelled", err: bitwarden.ErrUserCancelled},
		{name: "max_retries_exceeded", err: bitwarden.ErrMaxRetriesExceeded},
	}

	for _, consumer := range consumers {
		t.Run(consumer.name, func(t *testing.T) {
			for _, sentinel := range errorsToPreserve {
				t.Run(sentinel.name, func(t *testing.T) {
					client := &refreshErrorBitwardenClient{t: t, listErr: sentinel.err}
					keyring := NewKeyring(client)

					err := consumer.call(keyring)
					if !errors.Is(err, sentinel.err) {
						t.Fatalf("error = %v, want errors.Is(_, %v)", err, sentinel.err)
					}
					if calls := client.listCalls.Load(); calls != 1 {
						t.Errorf("ListItems calls = %d, want 1", calls)
					}
				})
			}
		})
	}
}

func TestKeyring_Remove_EvictsWithoutDeleting(t *testing.T) {
	// Arrange
	inputItem, inputPub := newED25519KeyItem(t, "key1")
	tk := newTestableKeyring([]bitwarden.Item{inputItem}, false)
	mockClient := tk.mock

	// Act
	actualErr := tk.Remove(inputPub)

	// Assert
	if actualErr != nil {
		t.Fatalf("Remove() error = %v", actualErr)
	}
	if len(mockClient.items) != 1 {
		t.Fatalf("vault items = %d, want 1 (Remove must not delete from vault)", len(mockClient.items))
	}
	actualKeys, err := tk.List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if containsKey(actualKeys, inputPub) {
		t.Error("List() still contains removed key")
	}
	if _, err := tk.Sign(inputPub, []byte("data")); !errors.Is(err, ErrKeyNotFound) {
		t.Errorf("Sign() error = %v, want ErrKeyNotFound", err)
	}
	if err := tk.Lock(nil); err != nil {
		t.Fatalf("Lock() error = %v", err)
	}
	mockClient.setLocked(false)
	actualKeys, err = tk.List()
	if err != nil {
		t.Fatalf("List() after lock error = %v", err)
	}
	if !containsKey(actualKeys, inputPub) {
		t.Error("List() after lock/unlock does not contain key")
	}
}

func TestKeyring_Add_UnhidesRemovedKey(t *testing.T) {
	// Arrange
	_, inputPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	inputItem, inputPub := sshKeyItemFromPrivateKey(t, "key1", inputPrivateKey)
	tk := newTestableKeyring([]bitwarden.Item{inputItem}, false)
	if err := tk.Remove(inputPub); err != nil {
		t.Fatalf("Remove() error = %v", err)
	}

	// Act
	actualErr := tk.Add(agent.AddedKey{PrivateKey: inputPrivateKey})

	// Assert
	if actualErr != nil {
		t.Fatalf("Add() error = %v", actualErr)
	}
	if tk.mock.createCalls != 0 {
		t.Errorf("createCalls = %d, want 0", tk.mock.createCalls)
	}
	actualKeys, err := tk.List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if !containsKey(actualKeys, inputPub) {
		t.Error("List() does not contain re-added key")
	}
}

func TestKeyring_Sign_PurgesWhenLocked(t *testing.T) {
	// Arrange
	inputItem, inputPub := newED25519KeyItem(t, "key1")
	tk := newTestableKeyring([]bitwarden.Item{inputItem}, false)
	if _, err := tk.List(); err != nil {
		t.Fatalf("List() error = %v", err)
	}
	tk.mock.setLocked(true)

	// Act
	_, actualErr := tk.Sign(inputPub, []byte("data"))

	// Assert
	if actualErr == nil {
		t.Fatal("Sign() succeeded with locked vault")
	}
	tk.mu.RLock()
	actualCached := len(tk.keys)
	tk.mu.RUnlock()
	if actualCached != 0 {
		t.Errorf("cached keys = %d, want 0", actualCached)
	}
}

func TestKeyring_Add_RejectsConstraints(t *testing.T) {
	_, inputPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	tests := []struct {
		name     string
		inputKey agent.AddedKey
	}{
		{name: "lifetime", inputKey: agent.AddedKey{PrivateKey: inputPrivateKey, LifetimeSecs: 60}},
		{name: "confirm", inputKey: agent.AddedKey{PrivateKey: inputPrivateKey, ConfirmBeforeUse: true}},
		{name: "extensions", inputKey: agent.AddedKey{PrivateKey: inputPrivateKey, ConstraintExtensions: []agent.ConstraintExtension{{ExtensionName: "x"}}}},
		{name: "certificate", inputKey: agent.AddedKey{PrivateKey: inputPrivateKey, Certificate: &cryptossh.Certificate{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			tk := newTestableKeyring(nil, false)

			// Act
			actualErr := tk.Add(tt.inputKey)

			// Assert
			if !errors.Is(actualErr, ErrUnsupportedConstraint) {
				t.Errorf("Add() error = %v, want ErrUnsupportedConstraint", actualErr)
			}
			if tk.mock.createCalls != 0 {
				t.Errorf("createCalls = %d, want 0", tk.mock.createCalls)
			}
			if tk.mock.listCalls != 0 {
				t.Errorf("listCalls = %d, want 0", tk.mock.listCalls)
			}
		})
	}
}

func TestKeyring_ListUsesCache(t *testing.T) {
	// Arrange
	inputItem, _ := newED25519KeyItem(t, "key1")
	tk := newTestableKeyring([]bitwarden.Item{inputItem}, false)

	// Act
	_, err1 := tk.List()
	_, err2 := tk.List()

	// Assert
	if err1 != nil || err2 != nil {
		t.Fatalf("List() errors = %v, %v", err1, err2)
	}
	if tk.mock.listCalls != 1 {
		t.Errorf("listCalls = %d, want 1", tk.mock.listCalls)
	}
}

func TestKeyring_ConcurrentRemoveAndLock(t *testing.T) {
	// Arrange
	inputItem, inputPub := newED25519KeyItem(t, "key1")
	tk := newTestableKeyring([]bitwarden.Item{inputItem}, false)
	var wg sync.WaitGroup

	// Act
	for i := range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch i % 4 {
			case 0:
				_ = tk.Remove(inputPub)
			case 1:
				_ = tk.Lock(nil)
				tk.mock.setLocked(false)
			case 2:
				_, _ = tk.List()
			default:
				_, _ = tk.Sign(inputPub, []byte("data"))
			}
		}()
	}
	wg.Wait()

	// Assert
	if len(tk.mock.items) != 1 {
		t.Errorf("vault items = %d, want 1", len(tk.mock.items))
	}
}

func TestKeyring_SignRSAFlagsOnEd25519(t *testing.T) {
	// Arrange
	inputItem, inputPub := newED25519KeyItem(t, "key1")
	tk := newTestableKeyring([]bitwarden.Item{inputItem}, false)

	// Act
	actualSig, err := tk.SignWithFlags(inputPub, []byte("data"), agent.SignatureFlagRsaSha256)

	// Assert
	if err != nil {
		t.Fatalf("SignWithFlags() error = %v", err)
	}
	if actualSig.Format != cryptossh.KeyAlgoED25519 {
		t.Errorf("Format = %q, want %q", actualSig.Format, cryptossh.KeyAlgoED25519)
	}
}

func TestKeyring_SignRSAFlags(t *testing.T) {
	// Arrange
	inputPrivateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	inputItem, inputPub := sshKeyItemFromPrivateKey(t, "rsa1", inputPrivateKey)
	tk := newTestableKeyring([]bitwarden.Item{inputItem}, false)

	// Act
	actualSig, err := tk.SignWithFlags(inputPub, []byte("data"), agent.SignatureFlagRsaSha512)

	// Assert
	if err != nil {
		t.Fatalf("SignWithFlags() error = %v", err)
	}
	if actualSig.Format != cryptossh.KeyAlgoRSASHA512 {
		t.Errorf("Format = %q, want %q", actualSig.Format, cryptossh.KeyAlgoRSASHA512)
	}
}

// purgeOnListClient purges the keyring after ListItems returns, simulating a
// vault lock racing with an in-flight lookup.
type purgeOnListClient struct {
	*mockBitwardenClient
	keyring     *Keyring
	purgeOnCall int
}

func (c *purgeOnListClient) ListItems(ctx context.Context) ([]bitwarden.Item, error) {
	items, err := c.mockBitwardenClient.ListItems(ctx)
	c.mu.Lock()
	calls := c.listCalls
	c.mu.Unlock()
	if calls == c.purgeOnCall {
		c.keyring.Purge()
	}
	return items, err
}

func TestKeyring_Remove_PurgeDuringLookupDropsHide(t *testing.T) {
	// Arrange
	inputItem, inputPub := newED25519KeyItem(t, "key1")
	mockClient := &purgeOnListClient{mockBitwardenClient: &mockBitwardenClient{items: []bitwarden.Item{inputItem}}, purgeOnCall: 1}
	keyring := NewKeyring(mockClient)
	mockClient.keyring = keyring

	// Act
	actualErr := keyring.Remove(inputPub)

	// Assert
	if actualErr != nil {
		t.Fatalf("Remove() error = %v", actualErr)
	}
	actualKeys, err := keyring.List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if !containsKey(actualKeys, inputPub) {
		t.Error("hide survived a purge: key missing after lock")
	}
}

func TestKeyring_Add_PurgeDuringRefreshSkipsCacheAppend(t *testing.T) {
	// Arrange
	_, inputPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	mockClient := &purgeOnListClient{mockBitwardenClient: &mockBitwardenClient{}, purgeOnCall: 1}
	keyring := NewKeyring(mockClient)
	mockClient.keyring = keyring

	// Act
	actualErr := keyring.Add(agent.AddedKey{PrivateKey: inputPrivateKey})

	// Assert
	if actualErr != nil {
		t.Fatalf("Add() error = %v", actualErr)
	}
	keyring.mu.RLock()
	defer keyring.mu.RUnlock()
	if len(keyring.keys) != 0 {
		t.Errorf("cached keys = %d, want 0 after purge", len(keyring.keys))
	}
}

func TestKeyring_Add_DoesNotDuplicateCachedKey(t *testing.T) {
	// Arrange
	_, inputPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	inputSigner, err := cryptossh.NewSignerFromKey(inputPrivateKey)
	if err != nil {
		t.Fatalf("NewSignerFromKey() error = %v", err)
	}
	tk := newTestableKeyring(nil, false)
	// The vault listing misses the key but a concurrent Add already cached it.
	mockClient := &cacheOnListClient{mockBitwardenClient: tk.mock, keyring: tk.Keyring, signer: inputSigner}
	tk.client = mockClient

	// Act
	actualErr := tk.Add(agent.AddedKey{PrivateKey: inputPrivateKey})

	// Assert
	if actualErr != nil {
		t.Fatalf("Add() error = %v", actualErr)
	}
	tk.mu.RLock()
	defer tk.mu.RUnlock()
	if len(tk.keys) != 1 {
		t.Errorf("cached keys = %d, want 1", len(tk.keys))
	}
}

// cacheOnListClient inserts signer into the keyring cache after CreateItem,
// simulating a concurrent Add that finished first.
type cacheOnListClient struct {
	*mockBitwardenClient
	keyring *Keyring
	signer  cryptossh.Signer
}

func (c *cacheOnListClient) CreateItem(ctx context.Context, req bitwarden.CreateItemRequest) (*bitwarden.Item, error) {
	item, err := c.mockBitwardenClient.CreateItem(ctx, req)
	c.keyring.mu.Lock()
	c.keyring.keys = append(c.keyring.keys, &SSHKeyItem{ID: "other", Signer: c.signer})
	c.keyring.mu.Unlock()
	return item, err
}
