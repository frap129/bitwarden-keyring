package dbus

import (
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/joe/bitwarden-keyring/internal/bitwarden"
	"github.com/joe/bitwarden-keyring/internal/mapping"
)

func TestHasMeaningfulAttrs(t *testing.T) {
	tests := []struct {
		name     string
		attrs    map[string]string
		expected bool
	}{
		{
			name:     "empty map",
			attrs:    map[string]string{},
			expected: false,
		},
		{
			name:     "nil map",
			attrs:    nil,
			expected: false,
		},
		{
			name:     "only xdg:schema",
			attrs:    map[string]string{"xdg:schema": "org.gnome.Secret.Storage"},
			expected: false,
		},
		{
			name:     "xdg:schema with empty value",
			attrs:    map[string]string{"xdg:schema": ""},
			expected: false,
		},
		{
			name:     "label attribute",
			attrs:    map[string]string{"label": "My Password"},
			expected: true,
		},
		{
			name:     "service attribute",
			attrs:    map[string]string{"service": "github.com"},
			expected: true,
		},
		{
			name:     "domain attribute",
			attrs:    map[string]string{"domain": "example.com"},
			expected: true,
		},
		{
			name:     "server attribute",
			attrs:    map[string]string{"server": "smtp.gmail.com"},
			expected: true,
		},
		{
			name:     "username attribute",
			attrs:    map[string]string{"username": "john"},
			expected: true,
		},
		{
			name:     "user attribute",
			attrs:    map[string]string{"user": "jane"},
			expected: true,
		},
		{
			name:     "mapping.AttrService",
			attrs:    map[string]string{mapping.AttrService: "myapp"},
			expected: true,
		},
		{
			name:     "mapping.AttrUsername",
			attrs:    map[string]string{mapping.AttrUsername: "admin"},
			expected: true,
		},
		{
			name:     "mapping.AttrDomain",
			attrs:    map[string]string{mapping.AttrDomain: "company.net"},
			expected: true,
		},
		{
			name:     "mapping.AttrServer",
			attrs:    map[string]string{mapping.AttrServer: "db.local"},
			expected: true,
		},
		{
			name:     "xdg:schema with label",
			attrs:    map[string]string{"xdg:schema": "org.gnome.Secret.Storage", "label": "Important"},
			expected: true,
		},
		{
			name:     "multiple meaningful attrs",
			attrs:    map[string]string{"service": "aws", "username": "root", "domain": "amazon.com"},
			expected: true,
		},
		{
			name:     "label with empty value",
			attrs:    map[string]string{"label": ""},
			expected: false,
		},
		{
			name:     "service with empty value",
			attrs:    map[string]string{"service": ""},
			expected: false,
		},
		{
			name:     "unrelated attributes only",
			attrs:    map[string]string{"foo": "bar", "baz": "qux"},
			expected: true,
		},
		{
			name:     "mixed meaningful and meaningless",
			attrs:    map[string]string{"foo": "bar", "username": "admin"},
			expected: true,
		},
		{
			name:     "case sensitive - LABEL not recognized",
			attrs:    map[string]string{"LABEL": "Test"},
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := hasMeaningfulAttrs(tt.attrs)
			if got != tt.expected {
				t.Errorf("hasMeaningfulAttrs(%v) = %v, want %v", tt.attrs, got, tt.expected)
			}
		})
	}
}

func TestHasMeaningfulAttrs_AllIdentityKeys(t *testing.T) {
	// Test all known identity keys
	identityKeys := []string{
		"label",
		"service",
		"domain",
		"server",
		"username",
		"user",
		mapping.AttrService,
		mapping.AttrUsername,
		mapping.AttrDomain,
		mapping.AttrServer,
	}

	for _, key := range identityKeys {
		t.Run("key:"+key, func(t *testing.T) {
			attrs := map[string]string{key: "somevalue"}
			if !hasMeaningfulAttrs(attrs) {
				t.Errorf("hasMeaningfulAttrs should return true for key %q", key)
			}
		})
	}
}

func defaultCollection(t *testing.T, svc *Service) *Collection {
	t.Helper()
	coll, ok := svc.collectionManager.GetCollection(DefaultCollectionPath)
	if !ok {
		t.Fatal("default collection missing")
	}
	return coll
}

func createItemProps(label string, attrs map[string]string) map[string]dbus.Variant {
	return map[string]dbus.Variant{
		PropItemLabel:      dbus.MakeVariant(label),
		PropItemAttributes: dbus.MakeVariant(attrs),
	}
}

func plainSecret(session dbus.ObjectPath, password string) Secret {
	return Secret{Session: session, Value: []byte(password), ContentType: "text/plain"}
}

func newURIItem(id, uri, username, password string) bitwarden.Item {
	return bitwarden.Item{
		ID:   id,
		Type: bitwarden.ItemTypeLogin,
		Name: "existing",
		Login: &bitwarden.Login{
			Username: &username,
			Password: &password,
			URIs:     []bitwarden.URI{{URI: uri}},
		},
	}
}

func vaultItems(fv *fakeVault) []bitwarden.Item {
	fv.mu.Lock()
	defer fv.mu.Unlock()
	items := make([]bitwarden.Item, 0, len(fv.items))
	for _, item := range fv.items {
		items = append(items, item)
	}
	return items
}

func fieldValue(item bitwarden.Item, name string) (string, bool) {
	for _, f := range item.Fields {
		if f.Name == name && f.Type == 0 {
			return f.Value, true
		}
	}
	return "", false
}

func TestCollection_CreateItem_PersistsCustomAttributes(t *testing.T) {
	// Arrange
	mockVault, mockClient := newFakeVault(t)
	svc := newTestService(t, mockClient)
	coll := defaultCollection(t, svc)
	inputSession := newOwnedPlainSession(t, svc)
	inputAttrs := map[string]string{"application": "org.app", "account": "me", "xdg:schema": "org.app.Schema"}

	// Act
	actualPath, _, actualErr := coll.CreateItem(createItemProps("App", inputAttrs), plainSecret(inputSession, "first"), false, ":1.5")

	// Assert
	if actualErr != nil {
		t.Fatalf("CreateItem = %v", actualErr)
	}
	actualItems := vaultItems(mockVault)
	if len(actualItems) != 1 {
		t.Fatalf("vault items = %d, want 1", len(actualItems))
	}
	for key, expectedValue := range inputAttrs {
		if actualValue, ok := fieldValue(actualItems[0], key); !ok || actualValue != expectedValue {
			t.Errorf("field %q = %q (present %v), want %q", key, actualValue, ok, expectedValue)
		}
	}
	actualItem, ok := svc.itemManager.GetItem(actualPath)
	if !ok {
		t.Fatalf("item %s not exported", actualPath)
	}
	actualItem.mu.RLock()
	cachedLogin := actualItem.bwItem.Login
	actualItem.mu.RUnlock()
	if cachedLogin != nil && cachedLogin.Password != nil {
		t.Error("cached item holds the secret")
	}

	// Act: replace with the same attributes
	actualReplacePath, _, actualErr := coll.CreateItem(createItemProps("App", inputAttrs), plainSecret(inputSession, "second"), true, ":1.5")

	// Assert
	if actualErr != nil {
		t.Fatalf("CreateItem(replace) = %v", actualErr)
	}
	if actualReplacePath != actualPath {
		t.Errorf("replace path = %s, want %s", actualReplacePath, actualPath)
	}
	actualItems = vaultItems(mockVault)
	if len(actualItems) != 1 {
		t.Fatalf("vault items after replace = %d, want 1", len(actualItems))
	}
	if p := actualItems[0].Login.Password; p == nil || *p != "second" {
		t.Errorf("password after replace = %v, want %q", p, "second")
	}
}

func TestCollection_CreateItem_ReplaceDoesNotMatchSubstringHost(t *testing.T) {
	// Arrange
	mockVault, mockClient := newFakeVault(t, newURIItem(testItemID, "https://github.com", "user", "original"))
	svc := newTestService(t, mockClient)
	coll := defaultCollection(t, svc)
	inputSession := newOwnedPlainSession(t, svc)
	inputAttrs := map[string]string{"service": "notgithub.com"}

	// Act
	_, _, actualErr := coll.CreateItem(createItemProps("Other", inputAttrs), plainSecret(inputSession, "new"), true, ":1.5")

	// Assert
	if actualErr != nil {
		t.Fatalf("CreateItem = %v", actualErr)
	}
	if actualCount := len(vaultItems(mockVault)); actualCount != 2 {
		t.Fatalf("vault items = %d, want 2", actualCount)
	}
	mockVault.mu.Lock()
	actualOriginal := mockVault.items[testItemID]
	mockVault.mu.Unlock()
	if p := actualOriginal.Login.Password; p == nil || *p != "original" {
		t.Errorf("original password = %v, want %q", p, "original")
	}
}

func TestCollection_CreateItem_ReplaceUpdatesMatching(t *testing.T) {
	// Arrange
	mockVault, mockClient := newFakeVault(t, newURIItem(testItemID, "https://github.com", "user", "original"))
	svc := newTestService(t, mockClient)
	coll := defaultCollection(t, svc)
	inputSession := newOwnedPlainSession(t, svc)
	inputAttrs := map[string]string{"service": "github.com", "username": "user"}
	expectedPath := ItemPathFromID(testItemID)

	// Act
	actualPath, _, actualErr := coll.CreateItem(createItemProps("GitHub", inputAttrs), plainSecret(inputSession, "new"), true, ":1.5")

	// Assert
	if actualErr != nil {
		t.Fatalf("CreateItem = %v", actualErr)
	}
	if actualPath != expectedPath {
		t.Errorf("path = %s, want %s", actualPath, expectedPath)
	}
	actualItems := vaultItems(mockVault)
	if len(actualItems) != 1 {
		t.Fatalf("vault items = %d, want 1", len(actualItems))
	}
	if p := actualItems[0].Login.Password; p == nil || *p != "new" {
		t.Errorf("password = %v, want %q", p, "new")
	}
	if actualItems[0].Name != "GitHub" {
		t.Errorf("name = %q, want %q", actualItems[0].Name, "GitHub")
	}
}

func TestCollection_CreateItem_ReplaceMatchesSameHostDifferentPath(t *testing.T) {
	// Arrange
	mockVault, mockClient := newFakeVault(t, newURIItem(testItemID, "https://github.com/a", "user", "original"))
	svc := newTestService(t, mockClient)
	coll := defaultCollection(t, svc)
	inputSession := newOwnedPlainSession(t, svc)
	inputAttrs := map[string]string{"service": "https://github.com/b"}

	// Act
	_, _, actualErr := coll.CreateItem(createItemProps("GitHub", inputAttrs), plainSecret(inputSession, "new"), true, ":1.5")

	// Assert
	if actualErr != nil {
		t.Fatalf("CreateItem = %v", actualErr)
	}
	actualItems := vaultItems(mockVault)
	if len(actualItems) != 1 {
		t.Fatalf("vault items = %d, want 1", len(actualItems))
	}
	if p := actualItems[0].Login.Password; p == nil || *p != "new" {
		t.Errorf("password = %v, want %q", p, "new")
	}
}

func TestCollection_CreateItem_InvalidPropertyTypes(t *testing.T) {
	tests := []struct {
		name       string
		inputProps map[string]dbus.Variant
	}{
		{"label not string", map[string]dbus.Variant{PropItemLabel: dbus.MakeVariant(uint32(1))}},
		{"attributes not string map", map[string]dbus.Variant{PropItemAttributes: dbus.MakeVariant("x")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			mockVault, mockClient := newFakeVault(t)
			svc := newTestService(t, mockClient)
			coll := defaultCollection(t, svc)
			inputSession := newOwnedPlainSession(t, svc)

			// Act
			_, _, actualErr := coll.CreateItem(tt.inputProps, plainSecret(inputSession, "pw"), false, ":1.5")

			// Assert
			if actualErr == nil || actualErr.Name != ErrInvalidArgs {
				t.Errorf("err = %v, want %s", actualErr, ErrInvalidArgs)
			}
			if actualCount := len(vaultItems(mockVault)); actualCount != 0 {
				t.Errorf("vault items = %d, want 0", actualCount)
			}
		})
	}
}

func TestCollection_CreateItem_ReplaceListsWithoutURLFilter(t *testing.T) {
	// Arrange
	mockVault, mockClient := newFakeVault(t, newURIItem(testItemID, "https://github.com/a", "user", "original"))
	svc := newTestService(t, mockClient)
	coll := defaultCollection(t, svc)
	inputSession := newOwnedPlainSession(t, svc)
	inputAttrs := map[string]string{"service": "https://github.com/b"}

	// Act
	_, _, actualErr := coll.CreateItem(createItemProps("GitHub", inputAttrs), plainSecret(inputSession, "new"), true, ":1.5")

	// Assert
	if actualErr != nil {
		t.Fatalf("CreateItem = %v", actualErr)
	}
	mockVault.mu.Lock()
	actualListURLs := slices.Clone(mockVault.listURLs)
	mockVault.mu.Unlock()
	if len(actualListURLs) == 0 {
		t.Fatal("replace path did not list items")
	}
	for _, actualURL := range actualListURLs {
		if actualURL != "" {
			t.Errorf("list called with url filter %q, want none", actualURL)
		}
	}
}

func TestCollection_CreateItem_ReplaceIgnoresReservedAttributes(t *testing.T) {
	// Arrange
	mockVault, mockClient := newFakeVault(t, newURIItem(testItemID, "https://github.com", "user", "original"))
	svc := newTestService(t, mockClient)
	coll := defaultCollection(t, svc)
	inputSession := newOwnedPlainSession(t, svc)
	inputAttrs := map[string]string{"service": "github.com", "username": "user", "created": "123"}

	// Act
	actualPath, _, actualErr := coll.CreateItem(createItemProps("GitHub", inputAttrs), plainSecret(inputSession, "new"), true, ":1.5")

	// Assert
	if actualErr != nil {
		t.Fatalf("CreateItem = %v", actualErr)
	}
	if actualPath != ItemPathFromID(testItemID) {
		t.Errorf("path = %s, want %s", actualPath, ItemPathFromID(testItemID))
	}
	actualItems := vaultItems(mockVault)
	if len(actualItems) != 1 {
		t.Fatalf("vault items = %d, want 1", len(actualItems))
	}
	if p := actualItems[0].Login.Password; p == nil || *p != "new" {
		t.Errorf("password = %v, want %q", p, "new")
	}
}

func TestCollection_CreateItem_ReplaceWithoutLabelKeepsName(t *testing.T) {
	// Arrange
	mockVault, mockClient := newFakeVault(t, newURIItem(testItemID, "https://github.com", "user", "original"))
	svc := newTestService(t, mockClient)
	coll := defaultCollection(t, svc)
	inputSession := newOwnedPlainSession(t, svc)
	inputProps := map[string]dbus.Variant{
		PropItemAttributes: dbus.MakeVariant(map[string]string{"service": "github.com", "username": "user"}),
	}

	// Act
	_, _, actualErr := coll.CreateItem(inputProps, plainSecret(inputSession, "new"), true, ":1.5")

	// Assert
	if actualErr != nil {
		t.Fatalf("CreateItem = %v", actualErr)
	}
	actualItems := vaultItems(mockVault)
	if len(actualItems) != 1 {
		t.Fatalf("vault items = %d, want 1", len(actualItems))
	}
	if actualItems[0].Name != "existing" {
		t.Errorf("name = %q, want %q", actualItems[0].Name, "existing")
	}
	if p := actualItems[0].Login.Password; p == nil || *p != "new" {
		t.Errorf("password = %v, want %q", p, "new")
	}
}

const otherItemID = "22222222-2222-2222-2222-222222222222"

func collectionItems(t *testing.T, coll *Collection) []dbus.ObjectPath {
	t.Helper()
	v, err := coll.Get(CollectionInterface, "Items")
	if err != nil {
		t.Fatalf("Get(Items) = %v", err)
	}
	paths, ok := v.Value().([]dbus.ObjectPath)
	if !ok {
		t.Fatalf("Items type = %T, want []dbus.ObjectPath", v.Value())
	}
	return paths
}

func deleteVaultItem(fv *fakeVault, id string) {
	fv.mu.Lock()
	delete(fv.items, id)
	fv.mu.Unlock()
}

func TestCollection_GetItems_LockedNoList(t *testing.T) {
	// Arrange
	mockVault, mockClient := newFakeVault(t, newURIItem(testItemID, "https://github.com", "user", "pw"))
	svc := newTestService(t, mockClient)
	coll := defaultCollection(t, svc)
	collectionItems(t, coll)
	setVaultLocked(mockVault, true)
	mockVault.mu.Lock()
	mockVault.listCalls = 0
	mockVault.mu.Unlock()

	// Act
	actualPaths := collectionItems(t, coll)

	// Assert
	if actualPaths == nil || len(actualPaths) != 0 {
		t.Errorf("Items = %#v, want empty slice", actualPaths)
	}
	mockVault.mu.Lock()
	actualListCalls := mockVault.listCalls
	mockVault.mu.Unlock()
	if actualListCalls != 0 {
		t.Errorf("listCalls = %d, want 0", actualListCalls)
	}
	if _, ok := svc.itemManager.GetItem(ItemPathFromID(testItemID)); !ok {
		t.Error("exported item removed while locked")
	}
}

func TestCollection_GetAll_LockedNoList(t *testing.T) {
	// Arrange
	mockVault, mockClient := newFakeVault(t, newURIItem(testItemID, "https://github.com", "user", "pw"))
	svc := newTestService(t, mockClient)
	coll := defaultCollection(t, svc)
	setVaultLocked(mockVault, true)

	// Act
	actualProps, actualErr := coll.GetAll(CollectionInterface)

	// Assert
	if actualErr != nil {
		t.Fatalf("GetAll = %v", actualErr)
	}
	if paths, _ := actualProps["Items"].Value().([]dbus.ObjectPath); len(paths) != 0 {
		t.Errorf("Items = %v, want empty", paths)
	}
	if locked, _ := actualProps["Locked"].Value().(bool); !locked {
		t.Error("Locked = false, want true")
	}
	mockVault.mu.Lock()
	defer mockVault.mu.Unlock()
	if mockVault.listCalls != 0 {
		t.Errorf("listCalls = %d, want 0", mockVault.listCalls)
	}
}

func TestCollection_ReconcileRemovesDeleted(t *testing.T) {
	// Arrange
	inputReprompt := newURIItem(otherItemID, "https://example.com", "user", "pw")
	inputReprompt.Reprompt = 1
	mockVault, mockClient := newFakeVault(t, newURIItem(testItemID, "https://github.com", "user", "pw"), inputReprompt)
	svc := newTestService(t, mockClient)
	coll := defaultCollection(t, svc)
	if initial := collectionItems(t, coll); len(initial) != 2 {
		t.Fatalf("initial Items = %v, want 2", initial)
	}
	deleteVaultItem(mockVault, testItemID)

	// Act
	actualPaths := collectionItems(t, coll)

	// Assert
	expectedPath := ItemPathFromID(otherItemID)
	if len(actualPaths) != 1 || actualPaths[0] != expectedPath {
		t.Errorf("Items = %v, want [%s]", actualPaths, expectedPath)
	}
	if _, ok := svc.itemManager.GetItem(ItemPathFromID(testItemID)); ok {
		t.Error("deleted item still exported")
	}
	if _, ok := svc.itemManager.GetItem(expectedPath); !ok {
		t.Error("reprompt item no longer exported")
	}
}

func TestCollection_ReconcileEmitsItemDeleted(t *testing.T) {
	// Arrange
	mockVault, mockClient := newFakeVault(t, newURIItem(testItemID, "https://github.com", "user", "pw"))
	svc := newTestService(t, mockClient)
	coll := defaultCollection(t, svc)
	collectionItems(t, coll)
	rec := recordEmits(t)
	deleteVaultItem(mockVault, testItemID)

	// Act
	collectionItems(t, coll)

	// Assert
	if !rec.Has(DefaultCollectionPath, CollectionInterface+".ItemDeleted") {
		t.Error("ItemDeleted not emitted on default collection")
	}
}

func TestCollection_SearchItems_UnfilteredReconciles(t *testing.T) {
	// Arrange
	mockVault, mockClient := newFakeVault(t, newURIItem(testItemID, "https://github.com", "user", "pw"))
	svc := newTestService(t, mockClient)
	coll := defaultCollection(t, svc)
	collectionItems(t, coll)
	deleteVaultItem(mockVault, testItemID)

	// Act
	_, actualErr := coll.SearchItems(map[string]string{})

	// Assert
	if actualErr != nil {
		t.Fatalf("SearchItems = %v", actualErr)
	}
	if _, ok := svc.itemManager.GetItem(ItemPathFromID(testItemID)); ok {
		t.Error("deleted item still exported after unfiltered search")
	}
}

func TestCollection_FilteredSearchDoesNotReconcile(t *testing.T) {
	// Arrange
	mockVault, mockClient := newFakeVault(t,
		newURIItem(testItemID, "https://github.com", "user", "pw"),
		newURIItem(otherItemID, "https://example.com", "user", "pw"))
	svc := newTestService(t, mockClient)
	coll := defaultCollection(t, svc)
	collectionItems(t, coll)
	deleteVaultItem(mockVault, otherItemID)

	// Act
	_, actualErr := coll.SearchItems(map[string]string{"service": "github.com"})

	// Assert
	if actualErr != nil {
		t.Fatalf("SearchItems = %v", actualErr)
	}
	for _, id := range []string{testItemID, otherItemID} {
		if _, ok := svc.itemManager.GetItem(ItemPathFromID(id)); !ok {
			t.Errorf("item %s removed by filtered search", id)
		}
	}
}

func TestCollection_CreateItem_ReplaceReconciles(t *testing.T) {
	// Arrange
	mockVault, mockClient := newFakeVault(t,
		newURIItem(testItemID, "https://github.com", "user", "pw"),
		newURIItem(otherItemID, "https://example.com", "user", "pw"))
	svc := newTestService(t, mockClient)
	coll := defaultCollection(t, svc)
	collectionItems(t, coll)
	deleteVaultItem(mockVault, otherItemID)
	inputSession := newOwnedPlainSession(t, svc)

	// Act
	_, _, actualErr := coll.CreateItem(createItemProps("GitHub", map[string]string{"service": "github.com", "username": "user"}), plainSecret(inputSession, "new"), true, ":1.5")

	// Assert
	if actualErr != nil {
		t.Fatalf("CreateItem = %v", actualErr)
	}
	if _, ok := svc.itemManager.GetItem(ItemPathFromID(otherItemID)); ok {
		t.Error("deleted item still exported after replace-path list")
	}
}

func TestItemManager_Reconcile(t *testing.T) {
	// Arrange
	_, mockClient := newFakeVault(t)
	svc := newTestService(t, mockClient)
	coll := defaultCollection(t, svc)
	keep := newURIItem(testItemID, "https://github.com", "user", "pw")
	gone := newURIItem(otherItemID, "https://example.com", "user", "pw")
	for _, item := range []bitwarden.Item{keep, gone} {
		if _, err := svc.itemManager.GetOrCreateItem(&item, coll); err != nil {
			t.Fatalf("GetOrCreateItem: %v", err)
		}
	}
	inputPresent := map[dbus.ObjectPath]bool{ItemPathFromID(testItemID): true}

	// Act
	actualRemoved := svc.itemManager.Reconcile(inputPresent, svc.itemManager.Generation())

	// Assert
	expectedRemoved := []dbus.ObjectPath{ItemPathFromID(otherItemID)}
	if !slices.Equal(actualRemoved, expectedRemoved) {
		t.Errorf("Reconcile = %v, want %v", actualRemoved, expectedRemoved)
	}
	if _, ok := svc.itemManager.GetItem(ItemPathFromID(testItemID)); !ok {
		t.Error("present item removed")
	}
	if _, ok := svc.itemManager.GetItem(ItemPathFromID(otherItemID)); ok {
		t.Error("absent item still exported")
	}
}

func TestCollection_SetLabel_EmitsSignals(t *testing.T) {
	// Arrange
	_, mockClient := newFakeVault(t)
	svc := newTestService(t, mockClient)
	coll := defaultCollection(t, svc)
	rec := recordEmits(t)

	// Act
	actualErr := coll.Set(CollectionInterface, "Label", dbus.MakeVariant("Work"))

	// Assert
	if actualErr != nil {
		t.Fatalf("Set(Label) = %v", actualErr)
	}
	actualProps := rec.Find(DefaultCollectionPath, PropertiesInterface+".PropertiesChanged")
	if len(actualProps) != 1 || len(actualProps[0]) != 3 || actualProps[0][0] != CollectionInterface {
		t.Fatalf("PropertiesChanged = %v, want one on %q", actualProps, CollectionInterface)
	}
	actualChanged, _ := actualProps[0][1].(map[string]dbus.Variant)
	if label, _ := actualChanged["Label"].Value().(string); label != "Work" {
		t.Errorf("changed = %v, want Label=%q", actualChanged, "Work")
	}
	actualColl := rec.Find(ServicePath, ServiceInterface+".CollectionChanged")
	if len(actualColl) != 1 || len(actualColl[0]) != 1 || actualColl[0][0] != DefaultCollectionPath {
		t.Errorf("CollectionChanged = %v, want [[%s]]", actualColl, DefaultCollectionPath)
	}
}

func TestCollection_SetLabel_Concurrent(t *testing.T) {
	// Arrange
	mockVault, mockClient := newFakeVault(t, newURIItem(testItemID, "https://github.com", "user", "pw"))
	svc := newTestService(t, mockClient)
	coll := defaultCollection(t, svc)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	mockVault.mu.Lock()
	mockVault.listHook = func() {
		entered <- struct{}{}
		<-release
	}
	mockVault.mu.Unlock()
	getDone := make(chan struct{})
	go func() {
		defer close(getDone)
		_, _ = coll.Get(CollectionInterface, "Items")
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("Get(Items) never reached the list handler")
	}
	t.Cleanup(func() { <-getDone })
	t.Cleanup(func() { close(release) })

	// Act
	setDone := make(chan *dbus.Error, 1)
	go func() { setDone <- coll.Set(CollectionInterface, "Label", dbus.MakeVariant("Work")) }()

	// Assert
	select {
	case actualErr := <-setDone:
		if actualErr != nil {
			t.Fatalf("Set(Label) = %v", actualErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Set(Label) blocked by in-flight Get(Items)")
	}
}

func TestItemManager_Reconcile_KeepsItemsNewerThanList(t *testing.T) {
	// Arrange
	_, mockClient := newFakeVault(t)
	svc := newTestService(t, mockClient)
	coll := defaultCollection(t, svc)
	inputBefore := svc.itemManager.Generation()
	inputItem := newURIItem(testItemID, "https://github.com", "user", "pw")
	if _, err := svc.itemManager.GetOrCreateItem(&inputItem, coll); err != nil {
		t.Fatalf("GetOrCreateItem: %v", err)
	}

	// Act
	actualRemoved := svc.itemManager.Reconcile(map[dbus.ObjectPath]bool{}, inputBefore)

	// Assert
	if len(actualRemoved) != 0 {
		t.Errorf("Reconcile = %v, want none", actualRemoved)
	}
	if _, ok := svc.itemManager.GetItem(ItemPathFromID(testItemID)); !ok {
		t.Error("item created after list snapshot was removed")
	}
}

func TestCollection_GetItems_ConcurrentCreateSurvivesReconcile(t *testing.T) {
	// Arrange
	mockVault, mockClient := newFakeVault(t)
	svc := newTestService(t, mockClient)
	coll := defaultCollection(t, svc)
	inputSession := newOwnedPlainSession(t, svc)
	rec := recordEmits(t)
	var createdPath dbus.ObjectPath
	var createErr *dbus.Error
	var once sync.Once
	mockVault.mu.Lock()
	mockVault.listHook = func() {
		once.Do(func() {
			createdPath, _, createErr = coll.CreateItem(createItemProps("New", map[string]string{"service": "new.example"}), plainSecret(inputSession, "pw"), false, ":1.5")
		})
	}
	mockVault.mu.Unlock()

	// Act
	collectionItems(t, coll)

	// Assert
	if createErr != nil {
		t.Fatalf("CreateItem = %v", createErr)
	}
	if _, ok := svc.itemManager.GetItem(createdPath); !ok {
		t.Error("item created during list was unexported")
	}
	for _, args := range rec.Find(DefaultCollectionPath, CollectionInterface+".ItemDeleted") {
		if len(args) == 1 && args[0] == createdPath {
			t.Error("ItemDeleted emitted for item created during list")
		}
	}
}
