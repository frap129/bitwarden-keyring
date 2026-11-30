package dbus

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/godbus/dbus/v5"
	"github.com/joe/bitwarden-keyring/internal/bitwarden"
	"github.com/joe/bitwarden-keyring/internal/mapping"
)

// Item represents a secret item exposed via D-Bus
type Item struct {
	conn           *dbus.Conn
	path           dbus.ObjectPath
	bwItem         *bitwarden.Item
	bwClient       *bitwarden.Client
	sessionManager *SessionManager
	collection     *Collection
	itemManager    *ItemManager
	mu             sync.RWMutex // guards bwItem; never held across backend calls
	writeMu        sync.Mutex   // serializes update's fetch/mutate/write cycle
}

// itemEntry represents an item in the process of being exported or already exported
type itemEntry struct {
	item  *Item
	ready chan struct{}
	err   error
	gen   uint64 // ItemManager generation at insertion
}

// ItemManager manages item objects
type ItemManager struct {
	conn           *dbus.Conn
	bwClient       *bitwarden.Client
	sessionManager *SessionManager
	items          map[dbus.ObjectPath]*itemEntry
	gen            uint64 // incremented for each inserted entry; guarded by mu
	mu             sync.RWMutex
	exportFunc     func(*Item) error // for testing; defaults to exportItem
}

// NewItemManager creates a new item manager
func NewItemManager(conn *dbus.Conn, bwClient *bitwarden.Client, sessionManager *SessionManager) *ItemManager {
	return &ItemManager{
		conn:           conn,
		bwClient:       bwClient,
		sessionManager: sessionManager,
		items:          make(map[dbus.ObjectPath]*itemEntry),
	}
}

// GetOrCreateItem gets or creates an Item for a Bitwarden item
func (im *ItemManager) GetOrCreateItem(bwItem *bitwarden.Item, collection *Collection) (*Item, error) {
	path := ItemPathFromID(bwItem.ID)

	// Fast path: check if entry exists
	im.mu.RLock()
	entry, exists := im.items[path]
	im.mu.RUnlock()

	if exists {
		// Wait for ready (export to complete or fail)
		<-entry.ready

		// Check if export failed
		if entry.err != nil {
			return nil, entry.err
		}

		// Update the backing item under item's lock (not manager's lock)
		entry.item.mu.Lock()
		entry.item.bwItem = redactedCopy(bwItem)
		entry.item.mu.Unlock()
		return entry.item, nil
	}

	// Create path: insert placeholder, unlock, export, signal ready
	entry = &itemEntry{
		ready: make(chan struct{}),
	}

	im.mu.Lock()
	// Double-check: another goroutine might have created it
	if existing, ok := im.items[path]; ok {
		im.mu.Unlock()
		// Wait for the other goroutine's export
		<-existing.ready
		if existing.err != nil {
			return nil, existing.err
		}
		// Update the backing item
		existing.item.mu.Lock()
		existing.item.bwItem = redactedCopy(bwItem)
		existing.item.mu.Unlock()
		return existing.item, nil
	}

	// We won the race, insert placeholder
	im.gen++
	entry.gen = im.gen
	im.items[path] = entry
	im.mu.Unlock()

	// Now export without holding the lock
	item := &Item{
		conn:           im.conn,
		path:           path,
		bwItem:         redactedCopy(bwItem),
		bwClient:       im.bwClient,
		sessionManager: im.sessionManager,
		collection:     collection,
		itemManager:    im,
	}

	// Use injected export function if set (for testing), else use real export
	exportFn := im.exportFunc
	if exportFn == nil {
		exportFn = im.exportItem
	}

	err := exportFn(item)
	if err != nil {
		// Export failed: set error, close ready, delete entry
		entry.err = err
		close(entry.ready)

		im.mu.Lock()
		delete(im.items, path)
		im.mu.Unlock()

		return nil, err
	}

	// Success: set item, close ready
	entry.item = item
	close(entry.ready)

	return item, nil
}

// redactedCopy returns a deep copy of item without passwords, TOTP seeds,
// SSH keys or hidden fields, suitable for caching.
func redactedCopy(item *bitwarden.Item) *bitwarden.Item {
	c := *item
	c.OrganizationID = clonePtr(item.OrganizationID)
	c.FolderID = clonePtr(item.FolderID)
	c.DeletedDate = clonePtr(item.DeletedDate)
	if item.Login != nil {
		login := bitwarden.Login{Username: clonePtr(item.Login.Username)}
		for _, u := range item.Login.URIs {
			login.URIs = append(login.URIs, bitwarden.URI{URI: u.URI, Match: clonePtr(u.Match)})
		}
		c.Login = &login
	}
	c.Notes = nil
	c.SecureNote = nil
	c.Card = nil
	c.Identity = nil
	c.SSHKey = nil
	c.Fields = nil
	for _, f := range item.Fields {
		if f.Type != 1 {
			c.Fields = append(c.Fields, f)
		}
	}
	return &c
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// GetItem retrieves an item by path
func (im *ItemManager) GetItem(path dbus.ObjectPath) (*Item, bool) {
	im.mu.RLock()
	entry, ok := im.items[path]
	im.mu.RUnlock()

	if !ok {
		return nil, false
	}

	// Wait for ready
	<-entry.ready

	// Check if export failed
	if entry.err != nil {
		return nil, false
	}

	return entry.item, true
}

// RemoveItem removes an item and unexports all its D-Bus interfaces
func (im *ItemManager) RemoveItem(path dbus.ObjectPath) {
	im.mu.RLock()
	entry, ok := im.items[path]
	im.mu.RUnlock()

	if ok {
		im.removeEntry(path, entry)
	}
}

// removeEntry removes entry if it is still the one exported at path and
// reports whether it did.
func (im *ItemManager) removeEntry(path dbus.ObjectPath, entry *itemEntry) bool {
	// Wait for export to complete (or fail)
	<-entry.ready

	im.mu.Lock()
	if im.items[path] != entry {
		im.mu.Unlock()
		return false
	}
	delete(im.items, path)
	im.mu.Unlock()

	// Unexport all interfaces that were exported (only if export succeeded and conn exists)
	if entry.err == nil && im.conn != nil {
		unexportDBusObject(im.conn, path, ItemInterface, true)
	}
	return true
}

// Generation returns the current export generation. Read it before listing
// items and pass it to Reconcile.
func (im *ItemManager) Generation() uint64 {
	im.mu.RLock()
	defer im.mu.RUnlock()
	return im.gen
}

// Reconcile removes every item exported at or before generation before whose
// path is not in present, and returns the removed paths. present must come
// from a full, successful list started after before was read.
func (im *ItemManager) Reconcile(present map[dbus.ObjectPath]bool, before uint64) []dbus.ObjectPath {
	im.mu.RLock()
	stale := make(map[dbus.ObjectPath]*itemEntry)
	for path, entry := range im.items {
		if entry.gen <= before && !present[path] {
			stale[path] = entry
		}
	}
	im.mu.RUnlock()

	var removed []dbus.ObjectPath
	for _, path := range slices.Sorted(maps.Keys(stale)) {
		if im.removeEntry(path, stale[path]) {
			removed = append(removed, path)
		}
	}
	return removed
}

// exportItem exports an item to D-Bus
func (im *ItemManager) exportItem(item *Item) error {
	return exportDBusObject(im.conn, item, item.path, ItemInterface, ItemIntrospectXML, true)
}

// ItemPathFromID creates an item path from a Bitwarden item ID
func ItemPathFromID(id string) dbus.ObjectPath {
	return dbus.ObjectPath(CollectionPath + "default/" + SanitizeID(id))
}

// Path returns the item's object path
func (i *Item) Path() dbus.ObjectPath {
	return i.path
}

// ID returns the Bitwarden item ID
func (i *Item) ID() string {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.bwItem.ID
}

// Delete deletes the item (D-Bus method)
func (i *Item) Delete() (dbus.ObjectPath, *dbus.Error) {
	ctx := context.Background()

	i.mu.RLock()
	id := i.bwItem.ID
	collPath := i.collection.path
	i.mu.RUnlock()

	if err := i.bwClient.DeleteItem(ctx, id); err != nil {
		return NoPrompt, toDBusError(err)
	}

	// Remove from manager and unexport all interfaces
	i.itemManager.RemoveItem(i.path)

	// Emit ItemDeleted signal using actual collection path
	EmitItemDeleted(i.conn, collPath, i.path)

	return NoPrompt, nil
}

// GetSecret returns the item's secret (D-Bus method). The secret is always
// fetched fresh from the vault; the cached item never holds it.
func (i *Item) GetSecret(sessionPath dbus.ObjectPath, sender dbus.Sender) (Secret, *dbus.Error) {
	session, dbusErr := i.sessionManager.GetSessionOrError(sessionPath, sender)
	if dbusErr != nil {
		return Secret{}, dbusErr
	}

	ctx := context.Background()
	locked, err := i.bwClient.IsLocked(ctx)
	if err != nil || locked {
		return Secret{}, newDBusError(ErrIsLocked, "Vault is locked")
	}

	fresh, err := i.bwClient.GetItem(ctx, i.ID())
	if err != nil {
		return Secret{}, toDBusError(err)
	}

	if fresh.Login == nil || fresh.Login.Password == nil {
		return Secret{}, toDBusError(fmt.Errorf("item has no password"))
	}

	if fresh.Reprompt == 1 {
		if err := i.bwClient.VerifyMasterPassword(ctx); err != nil {
			return Secret{}, newDBusError(ErrIsLocked, "Master password re-prompt failed")
		}
	}

	value, params, err := session.EncryptSecret([]byte(*fresh.Login.Password))
	if err != nil {
		return Secret{}, toDBusError(err)
	}

	return Secret{
		Session:     sessionPath,
		Parameters:  params,
		Value:       value,
		ContentType: "text/plain",
	}, nil
}

// update applies mutate to a freshly fetched copy of the item and writes it
// back. The cache and signals change only if the backend update succeeds.
func (i *Item) update(ctx context.Context, mutate func(*bitwarden.Item) error, changed map[string]dbus.Variant) *dbus.Error {
	i.writeMu.Lock()
	defer i.writeMu.Unlock()

	id := i.ID()
	fresh, err := i.bwClient.GetItem(ctx, id)
	if err != nil {
		return toDBusError(err)
	}
	if err := mutate(fresh); err != nil {
		return toDBusError(err)
	}
	updated, err := i.bwClient.UpdateItem(ctx, id, fresh.ToUpdateRequest())
	if err != nil {
		return toDBusError(err)
	}
	cached := redactedCopy(updated)
	i.mu.Lock()
	i.bwItem = cached
	collPath := i.collection.path
	i.mu.Unlock()

	EmitItemChanged(i.conn, collPath, i.path)
	if changed != nil {
		if _, ok := changed["Attributes"]; ok {
			changed["Attributes"] = dbus.MakeVariant(mapping.ItemToAttributes(cached))
		}
		EmitPropertiesChanged(i.conn, i.path, ItemInterface, changed)
	}
	return nil
}

// SetSecret sets the item's secret (D-Bus method)
func (i *Item) SetSecret(secret Secret, sender dbus.Sender) *dbus.Error {
	session, dbusErr := i.sessionManager.GetSessionOrError(secret.Session, sender)
	if dbusErr != nil {
		return dbusErr
	}

	decryptedValue, err := session.DecryptSecret(secret.Value, secret.Parameters)
	if err != nil {
		return toDBusError(fmt.Errorf("failed to decrypt secret: %w", err))
	}
	password := string(decryptedValue)

	return i.update(context.Background(), func(item *bitwarden.Item) error {
		if item.Login == nil {
			item.Login = &bitwarden.Login{}
		}
		item.Login.Password = &password
		return nil
	}, nil)
}

// Get implements org.freedesktop.DBus.Properties.Get
func (i *Item) Get(iface, property string) (dbus.Variant, *dbus.Error) {
	if iface != ItemInterface {
		return dbus.Variant{}, newDBusError(ErrUnknownInterface, "unknown interface: "+iface)
	}

	// Handle Locked property separately since it needs to query bwClient
	// without holding the lock
	if property == "Locked" {
		ctx := context.Background()
		return dbus.MakeVariant(i.bwClient.IsLockedSafe(ctx)), nil
	}

	i.mu.RLock()
	defer i.mu.RUnlock()

	switch property {
	case "Attributes":
		attrs := mapping.ItemToAttributes(i.bwItem)
		return dbus.MakeVariant(attrs), nil

	case "Label":
		return dbus.MakeVariant(i.bwItem.Name), nil

	case "Created":
		return dbus.MakeVariant(uint64(i.bwItem.CreationDate.Unix())), nil

	case "Modified":
		return dbus.MakeVariant(uint64(i.bwItem.RevisionDate.Unix())), nil

	default:
		return dbus.Variant{}, newDBusError(ErrUnknownProperty, "unknown property: "+property)
	}
}

// Set implements org.freedesktop.DBus.Properties.Set
func (i *Item) Set(iface, property string, value dbus.Variant) *dbus.Error {
	if iface != ItemInterface {
		return newDBusError(ErrUnknownInterface, "unknown interface: "+iface)
	}

	ctx := context.Background()

	switch property {
	case "Label":
		label, ok := value.Value().(string)
		if !ok {
			return newDBusError(ErrInvalidArgs, "invalid label type")
		}
		return i.update(ctx, func(item *bitwarden.Item) error {
			item.Name = label
			return nil
		}, map[string]dbus.Variant{"Label": dbus.MakeVariant(label)})

	case "Attributes":
		attrs, ok := value.Value().(map[string]string)
		if !ok {
			return newDBusError(ErrInvalidArgs, "invalid attributes type: expected map[string]string")
		}
		return i.update(ctx, func(item *bitwarden.Item) error {
			mapping.ReplaceItemAttributes(item, attrs)
			return nil
		}, map[string]dbus.Variant{"Attributes": {}})

	case "Locked", "Created", "Modified":
		return newDBusError(ErrPropertyReadOnly, "property is read-only: "+property)

	default:
		return newDBusError(ErrUnknownProperty, "unknown property: "+property)
	}
}

// GetAll implements org.freedesktop.DBus.Properties.GetAll
func (i *Item) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	if iface != ItemInterface {
		return nil, newDBusError(ErrUnknownInterface, "unknown interface: "+iface)
	}

	// Check lock state before holding the lock
	ctx := context.Background()
	locked := i.bwClient.IsLockedSafe(ctx)

	i.mu.RLock()
	defer i.mu.RUnlock()

	props := map[string]dbus.Variant{
		"Locked":     dbus.MakeVariant(locked),
		"Attributes": dbus.MakeVariant(mapping.ItemToAttributes(i.bwItem)),
		"Label":      dbus.MakeVariant(i.bwItem.Name),
		"Created":    dbus.MakeVariant(uint64(i.bwItem.CreationDate.Unix())),
		"Modified":   dbus.MakeVariant(uint64(i.bwItem.RevisionDate.Unix())),
	}

	return props, nil
}
