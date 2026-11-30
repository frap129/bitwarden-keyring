package ssh

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"slices"
	"sync"
	"time"

	cryptossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/joe/bitwarden-keyring/internal/bitwarden"
	"github.com/joe/bitwarden-keyring/internal/logging"
)

const keyCacheTTL = 30 * time.Second

// Keyring implements the agent.Agent interface using Bitwarden as the key store.
type Keyring struct {
	client   BitwardenClient
	mu       sync.RWMutex
	keys     []*SSHKeyItem       // cached keys, including hidden ones
	loadedAt time.Time           // when keys was last loaded from the vault
	hidden   map[string]struct{} // public key blobs removed via ssh-add -d
	purgeGen uint64              // incremented by Purge to discard in-flight refreshes
	ctx      context.Context
	debug    bool // enable debug logging
}

// NewKeyring creates a new Keyring backed by the given Bitwarden client.
func NewKeyring(client BitwardenClient) *Keyring {
	return &Keyring{
		client: client,
		hidden: make(map[string]struct{}),
		ctx:    context.Background(),
	}
}

// SetDebug enables or disables debug logging.
func (k *Keyring) SetDebug(debug bool) {
	k.debug = debug
}

func (k *Keyring) setContext(ctx context.Context) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.ctx = ctx
}

func (k *Keyring) context() context.Context {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.ctx == nil {
		return context.Background()
	}
	return k.ctx
}

// Purge drops all cached keys and forgets removed (hidden) keys.
func (k *Keyring) Purge() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.keys = nil
	k.loadedAt = time.Time{}
	k.hidden = make(map[string]struct{})
	k.purgeGen++
}

// refreshKeys reloads the SSH keys from Bitwarden and returns all of them,
// including hidden keys.
func (k *Keyring) refreshKeys(ctx context.Context) ([]*SSHKeyItem, error) {
	k.mu.RLock()
	gen := k.purgeGen
	k.mu.RUnlock()

	result, err := ListSSHKeys(ctx, k.client)
	if err != nil {
		return nil, err
	}

	// Log parse errors in debug mode
	if k.debug && len(result.Errors) > 0 {
		for _, parseErr := range result.Errors {
			logging.L.With("component", "ssh-agent").Warn("failed to parse key", "item", parseErr.ItemName, "error", parseErr.Err)
		}
	}

	k.mu.Lock()
	if gen == k.purgeGen {
		k.keys = result.Keys
		k.loadedAt = time.Now()
	}
	k.mu.Unlock()

	return result.Keys, nil
}

// cachedKeys returns the visible (not hidden) keys, served from cache while fresh.
func (k *Keyring) cachedKeys(ctx context.Context, force bool) ([]*SSHKeyItem, error) {
	if !force {
		k.mu.RLock()
		if !k.loadedAt.IsZero() && time.Since(k.loadedAt) < keyCacheTTL {
			visible := k.visibleLocked(k.keys)
			k.mu.RUnlock()
			return visible, nil
		}
		k.mu.RUnlock()
	}

	all, err := k.refreshKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to refresh keys: %w", err)
	}

	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.visibleLocked(all), nil
}

// visibleLocked filters out hidden keys. Caller must hold k.mu.
func (k *Keyring) visibleLocked(all []*SSHKeyItem) []*SSHKeyItem {
	visible := make([]*SSHKeyItem, 0, len(all))
	for _, key := range all {
		if key.Signer == nil {
			continue
		}
		if _, hidden := k.hidden[string(key.Signer.PublicKey().Marshal())]; hidden {
			continue
		}
		visible = append(visible, key)
	}
	return visible
}

// List returns the identities known to the agent.
func (k *Keyring) List() ([]*agent.Key, error) {
	keys, err := k.cachedKeys(k.context(), false)
	if err != nil {
		return nil, err
	}

	agentKeys := make([]*agent.Key, 0, len(keys))
	for _, key := range keys {
		pubKey := key.Signer.PublicKey()
		agentKeys = append(agentKeys, &agent.Key{
			Format:  pubKey.Type(),
			Blob:    pubKey.Marshal(),
			Comment: key.Name,
		})
	}

	return agentKeys, nil
}

// Sign has the agent sign the data using a protocol 2 key as defined
// in [PROTOCOL.agent] section 2.6.2.
func (k *Keyring) Sign(key cryptossh.PublicKey, data []byte) (*cryptossh.Signature, error) {
	return k.SignWithFlags(key, data, 0)
}

// SignWithFlags signs data with the specified flags.
func (k *Keyring) SignWithFlags(key cryptossh.PublicKey, data []byte, flags agent.SignatureFlags) (*cryptossh.Signature, error) {
	ctx := k.context()

	if locked, err := k.client.IsLocked(ctx); err != nil || locked {
		k.Purge()
	}

	keys, err := k.cachedKeys(ctx, false)
	if err != nil {
		return nil, err
	}
	sshKey, found := FindSSHKeyByPublicKey(keys, key)
	if !found {
		keys, err = k.cachedKeys(ctx, true)
		if err != nil {
			return nil, err
		}
		sshKey, found = FindSSHKeyByPublicKey(keys, key)
		if !found {
			return nil, ErrKeyNotFound
		}
	}

	if sshKey.Signer.PublicKey().Type() == cryptossh.KeyAlgoRSA {
		var algo string
		switch {
		case flags&agent.SignatureFlagRsaSha256 != 0:
			algo = cryptossh.KeyAlgoRSASHA256
		case flags&agent.SignatureFlagRsaSha512 != 0:
			algo = cryptossh.KeyAlgoRSASHA512
		}
		if algo != "" {
			if algSigner, ok := sshKey.Signer.(cryptossh.AlgorithmSigner); ok {
				return algSigner.SignWithAlgorithm(rand.Reader, data, algo)
			}
		}
	}

	return sshKey.Signer.Sign(rand.Reader, data)
}

// Add adds a key to the agent by creating an SSH key item in Bitwarden.
// If the key already exists in the vault it is made visible again.
func (k *Keyring) Add(key agent.AddedKey) error {
	if key.LifetimeSecs != 0 || key.ConfirmBeforeUse || len(key.ConstraintExtensions) > 0 || key.Certificate != nil {
		return ErrUnsupportedConstraint
	}
	if key.PrivateKey == nil {
		return fmt.Errorf("private key is required")
	}

	ctx := k.context()

	// Create a signer from the private key to get the public key
	signer, err := cryptossh.NewSignerFromKey(key.PrivateKey)
	if err != nil {
		return fmt.Errorf("failed to create signer from key: %w", err)
	}
	pubKey := signer.PublicKey()
	fingerprint := cryptossh.FingerprintSHA256(pubKey)

	k.mu.RLock()
	gen := k.purgeGen
	k.mu.RUnlock()

	all, err := k.refreshKeys(ctx)
	if err != nil {
		return fmt.Errorf("failed to refresh keys: %w", err)
	}

	if _, found := FindSSHKeyByPublicKey(all, pubKey); found {
		k.unhide(pubKey)
		if k.debug {
			logging.L.With("component", "ssh-agent").Info("key already exists, skipping", "fingerprint", fingerprint)
		}
		return nil
	}

	// Marshal the private key to OpenSSH format
	privateKeyPEM, err := marshalPrivateKeyOpenSSH(key.PrivateKey, key.Comment)
	if err != nil {
		return fmt.Errorf("failed to marshal private key: %w", err)
	}

	// Determine the item name
	name := key.Comment
	if name == "" {
		name = fingerprint
	}

	req := bitwarden.CreateItemRequest{
		Type: bitwarden.ItemTypeSSHKey,
		Name: name,
		SSHKey: &bitwarden.SSHKey{
			PrivateKey:     string(privateKeyPEM),
			PublicKey:      formatAuthorizedKey(pubKey, key.Comment),
			KeyFingerprint: fingerprint,
		},
	}

	createdItem, err := k.client.CreateItem(ctx, req)
	if err != nil {
		return fmt.Errorf("failed to create SSH key item: %w", err)
	}

	k.mu.Lock()
	if gen == k.purgeGen {
		if _, cached := FindSSHKeyByPublicKey(k.keys, pubKey); !cached {
			k.keys = append(k.keys, &SSHKeyItem{
				ID:     createdItem.ID,
				Name:   createdItem.Name,
				Signer: signer,
			})
		}
		delete(k.hidden, string(pubKey.Marshal()))
	}
	k.mu.Unlock()

	if k.debug {
		logging.L.With("component", "ssh-agent").Info("added key", "fingerprint", fingerprint, "item_id", createdItem.ID)
	}

	return nil
}

func (k *Keyring) unhide(pubKey cryptossh.PublicKey) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.hidden, string(pubKey.Marshal()))
}

// Remove evicts a key from the agent until the vault is locked or the key is
// added again. It never deletes the item from Bitwarden.
func (k *Keyring) Remove(key cryptossh.PublicKey) error {
	if key == nil {
		return fmt.Errorf("public key is required")
	}

	k.mu.RLock()
	gen := k.purgeGen
	k.mu.RUnlock()

	keys, err := k.cachedKeys(k.context(), false)
	if err != nil {
		return err
	}

	sshKey, found := FindSSHKeyByPublicKey(keys, key)
	if !found {
		return ErrKeyNotFound
	}

	targetBlob := key.Marshal()
	k.mu.Lock()
	if gen == k.purgeGen {
		k.hidden[string(targetBlob)] = struct{}{}
		k.keys = slices.DeleteFunc(k.keys, func(cached *SSHKeyItem) bool {
			return cached.Signer != nil && bytes.Equal(cached.Signer.PublicKey().Marshal(), targetBlob)
		})
	}
	k.mu.Unlock()

	if k.debug {
		logging.L.With("component", "ssh-agent").Info("removed key from agent", "fingerprint", cryptossh.FingerprintSHA256(key), "item_id", sshKey.ID)
	}

	return nil
}

// RemoveAll is intentionally not supported as a safety guard against bulk key deletion.
//
// This method is required by the agent.ExtendedAgent interface, but returning an error
// prevents accidental mass deletion of SSH keys from Bitwarden. SSH keys stored in
// Bitwarden should be deleted individually through explicit user action, not through
// the ssh-add -D command which could wipe all keys without confirmation.
//
// Callers should remove keys individually via Remove(key).
func (k *Keyring) RemoveAll() error {
	return ErrRemoveAllNotSupported
}

// Lock locks the Bitwarden vault, clearing the key cache.
//
// Note: The passphrase parameter is ignored. This agent implements vault-level
// locking rather than passphrase-based agent locking as used by ssh-agent.
// When the Bitwarden vault is locked, the agent cannot access any keys.
func (k *Keyring) Lock(passphrase []byte) error {
	err := k.client.Lock(k.context())
	k.Purge()
	if err != nil {
		return fmt.Errorf("failed to lock vault: %w", err)
	}
	return nil
}

// Unlock unlocks the Bitwarden vault and refreshes the key cache.
//
// Note: The passphrase parameter is ignored. This agent uses Bitwarden's
// authentication mechanism instead. The client will automatically prompt
// for the master password if the vault is locked (via SessionManager).
// This differs from ssh-agent's passphrase-based locking.
func (k *Keyring) Unlock(passphrase []byte) error {
	_, err := k.refreshKeys(k.context())
	return err
}

// Signers returns signers for all available keys.
func (k *Keyring) Signers() ([]cryptossh.Signer, error) {
	keys, err := k.cachedKeys(k.context(), false)
	if err != nil {
		return nil, err
	}

	signers := make([]cryptossh.Signer, 0, len(keys))
	for _, key := range keys {
		signers = append(signers, key.Signer)
	}

	return signers, nil
}

// Extension processes agent extensions.
// Currently no extensions are supported.
func (k *Keyring) Extension(extensionType string, contents []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

// Verify that Keyring implements agent.ExtendedAgent.
var _ agent.ExtendedAgent = (*Keyring)(nil)
