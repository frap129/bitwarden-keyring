package dbus

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/godbus/dbus/v5"

	"github.com/joe/bitwarden-keyring/internal/bitwarden"
)

// toDBusError converts backend errors to D-Bus errors with safe messages.
// It maps specific errors to their D-Bus equivalents and redacts generic errors
// to prevent information leakage.
func toDBusError(err error) *dbus.Error {
	if err == nil {
		return nil
	}

	// Map ErrVaultLocked to IsLocked error
	if errors.Is(err, bitwarden.ErrVaultLocked) {
		return &dbus.Error{
			Name: ErrIsLocked,
			Body: []interface{}{"Vault is locked"},
		}
	}

	// The Secret Service API has no dismissed error; a cancelled prompt leaves the vault locked
	if errors.Is(err, bitwarden.ErrUserCancelled) {
		return newDBusError(ErrIsLocked, "Prompt was dismissed")
	}

	// For all other errors (including APIError), return a generic "backend error"
	// This prevents leaking HTTP bodies or other sensitive information
	return &dbus.Error{
		Name: "org.freedesktop.Secret.Error.Failed",
		Body: []interface{}{"backend error"},
	}
}

// Service implements the org.freedesktop.Secret.Service interface
type Service struct {
	conn              *dbus.Conn
	bwClient          *bitwarden.Client
	sessionManager    *SessionManager
	collectionManager *CollectionManager
	itemManager       *ItemManager
	promptManager     *PromptManager
	mu                sync.RWMutex
}

// NewService creates a new Secret Service
func NewService(conn *dbus.Conn, bwClient *bitwarden.Client) (*Service, error) {
	sessionManager := NewSessionManager(conn)
	itemManager := NewItemManager(conn, bwClient, sessionManager)
	collectionManager := NewCollectionManager(conn, bwClient, itemManager, sessionManager)
	promptManager := NewPromptManager(conn, bwClient)

	svc := &Service{
		conn:              conn,
		bwClient:          bwClient,
		sessionManager:    sessionManager,
		collectionManager: collectionManager,
		itemManager:       itemManager,
		promptManager:     promptManager,
	}

	// Ensure default collection exists
	if _, err := collectionManager.EnsureDefaultCollection(); err != nil {
		return nil, err
	}
	svc.registerLockListener()

	return svc, nil
}

// registerLockListener emits PropertiesChanged(Locked) on the default
// collection whenever the client observes a lock state change. The listener
// must not call back into the client.
func (s *Service) registerLockListener() {
	s.bwClient.OnLockStateChange(func(locked bool) {
		EmitPropertiesChanged(s.conn, DefaultCollectionPath, CollectionInterface,
			map[string]dbus.Variant{"Locked": dbus.MakeVariant(locked)})
	})
}

// Export exports the service to D-Bus
func (s *Service) Export() error {
	// Export the service interface
	if err := s.conn.Export(s, ServicePath, ServiceInterface); err != nil {
		return fmt.Errorf("failed to export service: %w", err)
	}

	// Export properties interface
	if err := s.conn.Export(s, ServicePath, PropertiesInterface); err != nil {
		return fmt.Errorf("failed to export properties: %w", err)
	}

	// Export introspection
	if err := s.conn.Export(introspectable(ServiceIntrospectXML), ServicePath, "org.freedesktop.DBus.Introspectable"); err != nil {
		return fmt.Errorf("failed to export introspection: %w", err)
	}

	// Export alias path for default collection
	// This allows clients to access /org/freedesktop/secrets/aliases/default directly
	aliasDefaultPath := dbus.ObjectPath(AliasPath + "default")
	coll, _ := s.collectionManager.GetCollection(DefaultCollectionPath)
	if coll != nil {
		if err := s.conn.Export(coll, aliasDefaultPath, CollectionInterface); err != nil {
			return fmt.Errorf("failed to export collection at alias path: %w", err)
		}
		if err := s.conn.Export(coll, aliasDefaultPath, PropertiesInterface); err != nil {
			return fmt.Errorf("failed to export properties at alias path: %w", err)
		}
		if err := s.conn.Export(introspectable(CollectionIntrospectXML), aliasDefaultPath, "org.freedesktop.DBus.Introspectable"); err != nil {
			return fmt.Errorf("failed to export introspection at alias path: %w", err)
		}
	}

	// Request the bus name
	reply, err := s.conn.RequestName(BusName, dbus.NameFlagDoNotQueue)
	if err != nil {
		return fmt.Errorf("failed to request bus name: %w", err)
	}

	if reply != dbus.RequestNameReplyPrimaryOwner {
		return fmt.Errorf("bus name %s already taken", BusName)
	}

	return s.watchDisconnects()
}

// watchDisconnects cleans up sessions and prompts of peers that leave the bus.
func (s *Service) watchDisconnects() error {
	if err := s.conn.AddMatchSignal(
		dbus.WithMatchSender(busDaemonName),
		dbus.WithMatchObjectPath(busDaemonPath),
		dbus.WithMatchInterface(busDaemonName),
		dbus.WithMatchMember("NameOwnerChanged"),
	); err != nil {
		return fmt.Errorf("failed to watch NameOwnerChanged: %w", err)
	}

	ch := make(chan *dbus.Signal, 16)
	s.conn.Signal(ch)
	go func() {
		// ch is closed by godbus when the connection closes.
		for sig := range ch {
			s.handleSignal(sig)
		}
	}()
	return nil
}

const (
	busDaemonName = "org.freedesktop.DBus"
	busDaemonPath = dbus.ObjectPath("/org/freedesktop/DBus")
)

// handleSignal acts on NameOwnerChanged only when it comes from the bus daemon itself.
func (s *Service) handleSignal(sig *dbus.Signal) {
	if sig.Sender != busDaemonName || sig.Path != busDaemonPath || sig.Name != busDaemonName+".NameOwnerChanged" {
		return
	}
	var name, oldOwner, newOwner string
	if err := dbus.Store(sig.Body, &name, &oldOwner, &newOwner); err != nil {
		return
	}
	s.handleNameOwnerChanged(name, oldOwner, newOwner)
}

// handleNameOwnerChanged drops the sessions and prompts of a disconnected unique name.
func (s *Service) handleNameOwnerChanged(name, oldOwner, newOwner string) {
	if name != oldOwner || newOwner != "" {
		return
	}
	s.sessionManager.CloseSessionsOwnedBy(name)
	s.promptManager.RemovePromptsOwnedBy(name)
}

// OpenSession opens a new session (D-Bus method)
func (s *Service) OpenSession(algorithm string, input dbus.Variant, sender dbus.Sender) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
	// Extract input bytes (client's DH public key for encrypted sessions)
	var inputBytes []byte
	if input.Value() != nil {
		switch v := input.Value().(type) {
		case []byte:
			inputBytes = v
		case string:
			inputBytes = []byte(v)
		}
	}

	session, output, err := s.sessionManager.CreateSession(algorithm, inputBytes, string(sender))
	if err != nil {
		return dbus.Variant{}, NoPrompt, toDBusError(err)
	}

	return output, session.Path(), nil
}

// CreateCollection creates a new collection (D-Bus method)
func (s *Service) CreateCollection(properties map[string]dbus.Variant, alias string) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	if alias != "default" {
		return NoPrompt, NoPrompt, newDBusError(ErrNotSupported, "only the default collection is supported")
	}
	coll, err := s.collectionManager.EnsureDefaultCollection()
	if err != nil {
		return NoPrompt, NoPrompt, toDBusError(err)
	}

	return coll.Path(), NoPrompt, nil
}

// SearchItems searches for items matching attributes (D-Bus method)
func (s *Service) SearchItems(attributes map[string]string) ([]dbus.ObjectPath, []dbus.ObjectPath, *dbus.Error) {
	items, err := s.searchItemsInternal(context.Background(), attributes)
	if errors.Is(err, bitwarden.ErrVaultLocked) {
		return []dbus.ObjectPath{}, []dbus.ObjectPath{}, nil
	}
	if err != nil {
		return nil, nil, toDBusError(err)
	}
	if items == nil {
		items = []dbus.ObjectPath{}
	}

	return items, []dbus.ObjectPath{}, nil
}

// searchItemsInternal performs the actual search
func (s *Service) searchItemsInternal(ctx context.Context, attributes map[string]string) ([]dbus.ObjectPath, error) {
	coll, err := s.collectionManager.EnsureDefaultCollection()
	if err != nil {
		return nil, err
	}
	return searchAndFilterItems(ctx, s.bwClient, s.itemManager, coll, attributes)
}

// Unlock unlocks the specified objects (D-Bus method)
func (s *Service) Unlock(objects []dbus.ObjectPath, sender dbus.Sender) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	ctx := context.Background()

	// Check if already unlocked
	locked, err := s.bwClient.IsLocked(ctx)
	if err != nil {
		return nil, NoPrompt, toDBusError(err)
	}

	if !locked {
		// Already unlocked, return all objects
		return objects, NoPrompt, nil
	}

	// Create a prompt for unlocking
	prompt, err := s.promptManager.CreateUnlockPrompt(objects, string(sender))
	if err != nil {
		return nil, NoPrompt, toDBusError(err)
	}

	return nil, prompt.Path(), nil
}

// Lock locks the specified objects (D-Bus method)
func (s *Service) Lock(objects []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	ctx := context.Background()

	if err := s.bwClient.Lock(ctx); err != nil {
		return nil, NoPrompt, toDBusError(err)
	}

	return objects, NoPrompt, nil
}

// GetSecrets gets secrets for multiple items (D-Bus method)
func (s *Service) GetSecrets(items []dbus.ObjectPath, session dbus.ObjectPath, sender dbus.Sender) (map[dbus.ObjectPath]Secret, *dbus.Error) {
	// Validate session
	if _, dbusErr := s.sessionManager.GetSessionOrError(session, sender); dbusErr != nil {
		return nil, dbusErr
	}

	ctx := context.Background()

	// Trigger auto-unlock if needed
	if err := s.bwClient.EnsureUnlocked(ctx); err != nil {
		if errors.Is(err, bitwarden.ErrUserCancelled) || errors.Is(err, bitwarden.ErrVaultLocked) {
			return nil, &dbus.Error{Name: ErrIsLocked, Body: []interface{}{"Vault is locked"}}
		}
		return nil, toDBusError(err)
	}

	secrets := make(map[dbus.ObjectPath]Secret)

	for _, itemPath := range items {
		item, ok := s.itemManager.GetItem(itemPath)
		if !ok {
			continue
		}

		secret, dbusErr := item.GetSecret(session, sender)
		if dbusErr != nil {
			continue
		}

		secrets[itemPath] = secret
	}

	return secrets, nil
}

// ReadAlias returns the collection for the given alias (D-Bus method)
func (s *Service) ReadAlias(name string) (dbus.ObjectPath, *dbus.Error) {
	if name == "default" {
		return s.collectionManager.GetDefaultAlias(), nil
	}
	return NoPrompt, nil
}

// SetAlias sets the collection for the given alias (D-Bus method)
func (s *Service) SetAlias(name string, collection dbus.ObjectPath) *dbus.Error {
	if name == "default" && collection == DefaultCollectionPath {
		return nil
	}
	return newDBusError(ErrNotSupported, "aliases cannot be changed")
}

// Get implements org.freedesktop.DBus.Properties.Get
func (s *Service) Get(iface, property string) (dbus.Variant, *dbus.Error) {
	if iface != ServiceInterface {
		return dbus.Variant{}, newDBusError(ErrUnknownInterface, "unknown interface: "+iface)
	}

	switch property {
	case "Collections":
		paths := s.collectionManager.GetCollectionPaths()
		return dbus.MakeVariant(paths), nil

	default:
		return dbus.Variant{}, newDBusError(ErrUnknownProperty, "unknown property: "+property)
	}
}

// Set implements org.freedesktop.DBus.Properties.Set
func (s *Service) Set(iface, property string, value dbus.Variant) *dbus.Error {
	if iface != ServiceInterface {
		return newDBusError(ErrUnknownInterface, "unknown interface: "+iface)
	}
	if property == "Collections" {
		return newDBusError(ErrPropertyReadOnly, "property is read-only: "+property)
	}
	return newDBusError(ErrUnknownProperty, "unknown property: "+property)
}

// GetAll implements org.freedesktop.DBus.Properties.GetAll
func (s *Service) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	if iface != ServiceInterface {
		return nil, newDBusError(ErrUnknownInterface, "unknown interface: "+iface)
	}

	props := map[string]dbus.Variant{
		"Collections": dbus.MakeVariant(s.collectionManager.GetCollectionPaths()),
	}

	return props, nil
}
