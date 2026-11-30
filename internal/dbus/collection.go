package dbus

import (
	"context"
	"fmt"
	"maps"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/joe/bitwarden-keyring/internal/bitwarden"
	"github.com/joe/bitwarden-keyring/internal/mapping"
)

// Collection represents a secret collection exposed via D-Bus
type Collection struct {
	conn           *dbus.Conn
	path           dbus.ObjectPath
	name           string
	label          string
	bwClient       *bitwarden.Client
	itemManager    *ItemManager
	sessionManager *SessionManager
	mu             sync.RWMutex
}

// CollectionManager manages collection objects
type CollectionManager struct {
	conn           *dbus.Conn
	bwClient       *bitwarden.Client
	itemManager    *ItemManager
	sessionManager *SessionManager
	collections    map[dbus.ObjectPath]*Collection
	defaultAlias   dbus.ObjectPath
	mu             sync.RWMutex
	exportFunc     func(*Collection) error // for testing; defaults to exportCollection
}

// NewCollectionManager creates a new collection manager
func NewCollectionManager(conn *dbus.Conn, bwClient *bitwarden.Client, itemManager *ItemManager, sessionManager *SessionManager) *CollectionManager {
	return &CollectionManager{
		conn:           conn,
		bwClient:       bwClient,
		itemManager:    itemManager,
		sessionManager: sessionManager,
		collections:    make(map[dbus.ObjectPath]*Collection),
		defaultAlias:   DefaultCollectionPath,
	}
}

// EnsureDefaultCollection ensures the default collection exists
func (cm *CollectionManager) EnsureDefaultCollection() (*Collection, error) {
	path := DefaultCollectionPath

	cm.mu.Lock()
	defer cm.mu.Unlock()

	if coll, ok := cm.collections[path]; ok {
		return coll, nil
	}

	coll := &Collection{
		conn:           cm.conn,
		path:           path,
		name:           "default",
		label:          "Default",
		bwClient:       cm.bwClient,
		itemManager:    cm.itemManager,
		sessionManager: cm.sessionManager,
	}

	exportFn := cm.exportFunc
	if exportFn == nil {
		exportFn = cm.exportCollection
	}
	if err := exportFn(coll); err != nil {
		return nil, err
	}

	cm.collections[path] = coll
	return coll, nil
}

// GetCollection retrieves a collection by path
func (cm *CollectionManager) GetCollection(path dbus.ObjectPath) (*Collection, bool) {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	coll, ok := cm.collections[path]
	return coll, ok
}

// GetCollectionPaths returns all collection paths
func (cm *CollectionManager) GetCollectionPaths() []dbus.ObjectPath {
	cm.mu.RLock()
	defer cm.mu.RUnlock()

	paths := make([]dbus.ObjectPath, 0, len(cm.collections))
	for path := range cm.collections {
		paths = append(paths, path)
	}
	return paths
}

// GetDefaultAlias returns the default collection path
func (cm *CollectionManager) GetDefaultAlias() dbus.ObjectPath {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return cm.defaultAlias
}

// exportCollection exports a collection to D-Bus
func (cm *CollectionManager) exportCollection(coll *Collection) error {
	return exportDBusObject(cm.conn, coll, coll.path, CollectionInterface, CollectionIntrospectXML, true)
}

// Path returns the collection's object path
func (c *Collection) Path() dbus.ObjectPath {
	return c.path
}

// lastSyncUnix returns the last sync time from Bitwarden status as a Unix timestamp.
// Returns 0 if the status call fails or lastSync is empty.
// Note: Status() uses doRequest which already checks HTTP status codes >= 400, so
// we don't need to check status.Success here - an API error would have been returned
// as an HTTP error.
func (c *Collection) lastSyncUnix(ctx context.Context) int64 {
	status, err := c.bwClient.Status(ctx)
	if err != nil {
		return 0
	}
	lastSync := status.Data.Template.LastSync
	if lastSync == nil || *lastSync == "" {
		return 0
	}
	// Try RFC3339Nano first (Bitwarden format), then RFC3339
	t, err := time.Parse(time.RFC3339Nano, *lastSync)
	if err != nil {
		t, err = time.Parse(time.RFC3339, *lastSync)
		if err != nil {
			return 0
		}
	}
	u := t.Unix()
	if u < 0 {
		return 0
	}
	return u
}

// systemAttrs are item metadata attributes that are never stored and never
// used for matching.
var systemAttrs = map[string]bool{"created": true, "modified": true, "locked": true}

// hasMeaningfulAttrs reports whether attrs has a non-empty value for a key
// other than the schema and system attributes. This prevents accidental
// replacement when attrs is empty or only has schema.
func hasMeaningfulAttrs(attrs map[string]string) bool {
	for key, value := range attrs {
		if value == "" {
			continue
		}
		if key == mapping.AttrSchema || systemAttrs[key] {
			continue
		}
		return true
	}
	return false
}

// Delete deletes the collection (D-Bus method)
func (c *Collection) Delete() (dbus.ObjectPath, *dbus.Error) {
	// We don't support deleting the default collection
	return NoPrompt, toDBusError(fmt.Errorf("cannot delete default collection"))
}

// SearchItems searches for items matching the given attributes (D-Bus method)
func (c *Collection) SearchItems(attributes map[string]string) ([]dbus.ObjectPath, *dbus.Error) {
	ctx := context.Background()

	results, err := searchAndFilterItems(ctx, c.bwClient, c.itemManager, c, attributes)
	if err != nil {
		return nil, toDBusError(err)
	}

	return results, nil
}

// CreateItem creates a new item in the collection (D-Bus method)
func (c *Collection) CreateItem(properties map[string]dbus.Variant, secret Secret, replace bool, sender dbus.Sender) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	ctx := context.Background()

	label, hasLabel := "Unnamed", false
	if labelVar, ok := properties[PropItemLabel]; ok {
		l, ok := labelVar.Value().(string)
		if !ok {
			return NoPrompt, NoPrompt, newDBusError(ErrInvalidArgs, "invalid label type")
		}
		label, hasLabel = l, true
	}

	var attrs map[string]string
	if attrsVar, ok := properties[PropItemAttributes]; ok {
		a, ok := attrsVar.Value().(map[string]string)
		if !ok {
			return NoPrompt, NoPrompt, newDBusError(ErrInvalidArgs, "invalid attributes type: expected map[string]string")
		}
		attrs = a
	}

	session, dbusErr := c.sessionManager.GetSessionOrError(secret.Session, sender)
	if dbusErr != nil {
		return NoPrompt, NoPrompt, dbusErr
	}

	decryptedValue, err := session.DecryptSecret(secret.Value, secret.Parameters)
	if err != nil {
		return NoPrompt, NoPrompt, toDBusError(fmt.Errorf("failed to decrypt secret: %w", err))
	}
	password := string(decryptedValue)

	// Only replace if attrs contains meaningful identity attributes
	if replace && hasMeaningfulAttrs(attrs) {
		// bw serve's url filter honors per-URI match settings, so list all
		// items and match locally to avoid missing a candidate.
		before := c.itemManager.Generation()
		items, err := c.bwClient.ListItems(ctx)
		if err != nil {
			// If we can't fetch candidate items, we can't safely replace - fail the operation
			return NoPrompt, NoPrompt, toDBusError(
				fmt.Errorf("cannot check for existing items: %w", err))
		}
		reconcileExported(c.itemManager, c, items, before)
		matchAttrs := maps.Clone(attrs)
		maps.DeleteFunc(matchAttrs, func(key, _ string) bool { return systemAttrs[key] })
		for _, candidate := range items {
			if !mapping.MatchesAttributes(&candidate, matchAttrs) {
				continue
			}
			dbusItem, err := c.itemManager.GetOrCreateItem(&candidate, c)
			if err != nil {
				return NoPrompt, NoPrompt, toDBusError(err)
			}
			changed := map[string]dbus.Variant{"Attributes": {}}
			if hasLabel {
				changed["Label"] = dbus.MakeVariant(label)
			}
			if dbusErr := dbusItem.update(ctx, func(item *bitwarden.Item) error {
				mapping.UpdateItemFromAttributes(item, attrs)
				if item.Login == nil {
					item.Login = &bitwarden.Login{}
				}
				item.Login.Password = &password
				if hasLabel {
					item.Name = label
				}
				return nil
			}, changed); dbusErr != nil {
				return NoPrompt, NoPrompt, dbusErr
			}
			return dbusItem.Path(), NoPrompt, nil
		}
	}

	item := bitwarden.Item{
		Type:  bitwarden.ItemTypeLogin,
		Name:  label,
		Login: &bitwarden.Login{Password: &password},
	}
	mapping.UpdateItemFromAttributes(&item, attrs)

	created, err := c.bwClient.CreateItem(ctx, item.ToUpdateRequest())
	if err != nil {
		return NoPrompt, NoPrompt, toDBusError(err)
	}

	dbusItem, err := c.itemManager.GetOrCreateItem(created, c)
	if err != nil {
		return NoPrompt, NoPrompt, toDBusError(err)
	}

	EmitItemCreated(c.conn, c.path, dbusItem.Path())

	return dbusItem.Path(), NoPrompt, nil
}

// Get implements org.freedesktop.DBus.Properties.Get
func (c *Collection) Get(iface, property string) (dbus.Variant, *dbus.Error) {
	if iface != CollectionInterface {
		return dbus.Variant{}, newDBusError(ErrUnknownInterface, "unknown interface: "+iface)
	}

	// Handle timestamp properties outside the lock — they only need bwClient (immutable).
	switch property {
	case "Created", "Modified":
		return dbus.MakeVariant(uint64(c.lastSyncUnix(context.Background()))), nil
	}

	ctx := context.Background()

	switch property {
	case "Items":
		paths, err := c.itemPaths(ctx)
		if err != nil {
			return dbus.Variant{}, toDBusError(err)
		}
		return dbus.MakeVariant(paths), nil

	case "Label":
		c.mu.RLock()
		label := c.label
		c.mu.RUnlock()
		return dbus.MakeVariant(label), nil

	case "Locked":
		return dbus.MakeVariant(c.bwClient.IsLockedSafe(ctx)), nil

	default:
		return dbus.Variant{}, newDBusError(ErrUnknownProperty, "unknown property: "+property)
	}
}

// itemPaths returns the exported login item paths, or none while locked.
func (c *Collection) itemPaths(ctx context.Context) ([]dbus.ObjectPath, error) {
	if c.bwClient.IsLockedSafe(ctx) {
		return []dbus.ObjectPath{}, nil
	}
	return getLoginItemPaths(ctx, c.bwClient, c.itemManager, c)
}

// Set implements org.freedesktop.DBus.Properties.Set
func (c *Collection) Set(iface, property string, value dbus.Variant) *dbus.Error {
	if iface != CollectionInterface {
		return newDBusError(ErrUnknownInterface, "unknown interface: "+iface)
	}

	switch property {
	case "Label":
		label, ok := value.Value().(string)
		if !ok {
			return newDBusError(ErrInvalidArgs, "invalid label type")
		}
		c.mu.Lock()
		c.label = label
		c.mu.Unlock()
		EmitCollectionChanged(c.conn, c.path)
		EmitPropertiesChanged(c.conn, c.path, CollectionInterface, map[string]dbus.Variant{"Label": dbus.MakeVariant(label)})
		return nil

	case "Items", "Locked", "Created", "Modified":
		return newDBusError(ErrPropertyReadOnly, "property is read-only: "+property)

	default:
		return newDBusError(ErrUnknownProperty, "unknown property: "+property)
	}
}

// GetAll implements org.freedesktop.DBus.Properties.GetAll
func (c *Collection) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	if iface != CollectionInterface {
		return nil, newDBusError(ErrUnknownInterface, "unknown interface: "+iface)
	}

	// Fetch timestamp outside the lock — it only needs bwClient (immutable).
	ts := uint64(c.lastSyncUnix(context.Background()))

	ctx := context.Background()

	locked := c.bwClient.IsLockedSafe(ctx)

	paths := []dbus.ObjectPath{}
	if !locked {
		if listed, err := getLoginItemPaths(ctx, c.bwClient, c.itemManager, c); err == nil {
			paths = listed
		}
	}

	c.mu.RLock()
	label := c.label
	c.mu.RUnlock()

	props := map[string]dbus.Variant{
		"Items":    dbus.MakeVariant(paths),
		"Label":    dbus.MakeVariant(label),
		"Locked":   dbus.MakeVariant(locked),
		"Created":  dbus.MakeVariant(ts),
		"Modified": dbus.MakeVariant(ts),
	}

	return props, nil
}
