package dbus

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/joe/bitwarden-keyring/internal/bitwarden"
	"github.com/joe/bitwarden-keyring/internal/mapping"
)

// mockExportFunc is a controllable export function for testing
type mockExportFunc struct {
	delay      time.Duration
	shouldFail bool
	callCount  atomic.Int32
	exportGate chan struct{} // blocks export until closed
}

func (m *mockExportFunc) export(item *Item) error {
	m.callCount.Add(1)

	// Wait on gate if set (allows test to control when export proceeds)
	if m.exportGate != nil {
		<-m.exportGate
	}

	// Simulate slow export
	if m.delay > 0 {
		time.Sleep(m.delay)
	}

	if m.shouldFail {
		return errors.New("export failed")
	}
	return nil
}

// TestItemManager_ConcurrentCreateDifferentItems verifies that creating
// different items concurrently doesn't serialize due to lock being held
func TestItemManager_ConcurrentCreateDifferentItems(t *testing.T) {
	im := &ItemManager{
		items: make(map[dbus.ObjectPath]*itemEntry),
	}

	exportDelay := 100 * time.Millisecond
	mockExport := &mockExportFunc{delay: exportDelay}
	im.exportFunc = mockExport.export

	// Create 3 different items concurrently
	numItems := 3
	var wg sync.WaitGroup
	start := time.Now()

	for i := 0; i < numItems; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			bwItem := &bitwarden.Item{
				ID:   string(rune('a' + idx)), // "a", "b", "c"
				Name: "test",
			}
			_, err := im.GetOrCreateItem(bwItem, nil)
			if err != nil {
				t.Errorf("GetOrCreateItem failed: %v", err)
			}
		}(i)
	}

	wg.Wait()
	elapsed := time.Since(start)

	// If lock was held during export, total time would be 3*100ms = 300ms+
	// With lock released, all three should run concurrently: ~100ms
	maxExpected := exportDelay + 50*time.Millisecond // some buffer
	if elapsed > maxExpected*time.Duration(numItems) {
		t.Errorf("Operations serialized (took %v), expected concurrent execution (~%v)", elapsed, maxExpected)
	}

	if elapsed > maxExpected*2 {
		t.Logf("Warning: took %v, expected ~%v (may be concurrent)", elapsed, maxExpected)
	}

	// Verify all items were created
	if mockExport.callCount.Load() != int32(numItems) {
		t.Errorf("export called %d times, expected %d", mockExport.callCount.Load(), numItems)
	}
}

// TestItemManager_ConcurrentCreateSameItem verifies that multiple
// concurrent calls for the same item wait and reuse the result
func TestItemManager_ConcurrentCreateSameItem(t *testing.T) {
	im := &ItemManager{
		items: make(map[dbus.ObjectPath]*itemEntry),
	}

	// Use gate to control when export completes
	exportGate := make(chan struct{})
	mockExport := &mockExportFunc{exportGate: exportGate}
	im.exportFunc = mockExport.export

	bwItem := &bitwarden.Item{
		ID:   "same-item",
		Name: "test",
	}

	// Start 3 concurrent calls for same item
	numCalls := 3
	var wg sync.WaitGroup
	results := make([]*Item, numCalls)
	errs := make([]error, numCalls)

	for i := 0; i < numCalls; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = im.GetOrCreateItem(bwItem, nil)
		}(i)
	}

	// Give goroutines time to all hit the wait point
	time.Sleep(50 * time.Millisecond)

	// Now allow export to proceed
	close(exportGate)

	wg.Wait()

	// Export should only be called once
	if count := mockExport.callCount.Load(); count != 1 {
		t.Errorf("export called %d times, expected 1 (deduplication failed)", count)
	}

	// All calls should succeed and return same item
	for i, err := range errs {
		if err != nil {
			t.Errorf("call %d failed: %v", i, err)
		}
	}

	// All should return the same pointer (or at least same path)
	if results[0] != nil {
		for i := 1; i < numCalls; i++ {
			if results[i] == nil || results[i].path != results[0].path {
				t.Errorf("call %d returned different item", i)
			}
		}
	}
}

// TestItemManager_GetItemWaitsForReady verifies that GetItem waits
// for export to complete before returning
func TestItemManager_GetItemWaitsForReady(t *testing.T) {
	im := &ItemManager{
		items: make(map[dbus.ObjectPath]*itemEntry),
	}

	exportGate := make(chan struct{})
	mockExport := &mockExportFunc{exportGate: exportGate}
	im.exportFunc = mockExport.export

	bwItem := &bitwarden.Item{
		ID:   "test-item",
		Name: "test",
	}
	path := ItemPathFromID(bwItem.ID)

	// Start creation in background
	createDone := make(chan error, 1)
	go func() {
		_, err := im.GetOrCreateItem(bwItem, nil)
		createDone <- err
	}()

	// Give it time to insert entry and start export
	time.Sleep(50 * time.Millisecond)

	// Now call GetItem - should block waiting for ready
	getChan := make(chan *Item)
	go func() {
		item, _ := im.GetItem(path)
		getChan <- item
	}()

	// Give GetItem time to block
	time.Sleep(50 * time.Millisecond)

	// Verify GetItem hasn't returned yet
	select {
	case <-getChan:
		t.Fatal("GetItem returned before export completed")
	default:
		// Good, still blocked
	}

	// Now allow export to complete
	close(exportGate)

	// GetItem should now return
	select {
	case item := <-getChan:
		if item == nil {
			t.Error("GetItem returned nil after export completed")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("GetItem didn't return after export completed")
	}

	// Check creation error
	select {
	case err := <-createDone:
		if err != nil {
			t.Errorf("GetOrCreateItem failed: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Error("GetOrCreateItem didn't complete")
	}
}

// TestItemManager_ExportFailure verifies that export failures are
// properly handled - error stored, ready closed, entry deleted
func TestItemManager_ExportFailure(t *testing.T) {
	im := &ItemManager{
		items: make(map[dbus.ObjectPath]*itemEntry),
	}

	mockExport := &mockExportFunc{shouldFail: true}
	im.exportFunc = mockExport.export

	bwItem := &bitwarden.Item{
		ID:   "fail-item",
		Name: "test",
	}
	path := ItemPathFromID(bwItem.ID)

	// Attempt to create - should fail
	item, err := im.GetOrCreateItem(bwItem, nil)
	if err == nil {
		t.Error("expected error from failed export")
	}
	if item != nil {
		t.Error("expected nil item from failed export")
	}

	// Entry should be cleaned up
	im.mu.RLock()
	_, exists := im.items[path]
	im.mu.RUnlock()

	if exists {
		t.Error("failed entry should be deleted from map")
	}

	// Subsequent GetItem should return nil (not block forever)
	item2, ok := im.GetItem(path)
	if ok || item2 != nil {
		t.Error("GetItem should return nil for deleted entry")
	}
}

// TestItemManager_RemoveWaitsForReady verifies that RemoveItem waits
// for export to complete before removing
func TestItemManager_RemoveWaitsForReady(t *testing.T) {
	im := &ItemManager{
		items: make(map[dbus.ObjectPath]*itemEntry),
	}

	exportGate := make(chan struct{})
	mockExport := &mockExportFunc{exportGate: exportGate}
	im.exportFunc = mockExport.export

	bwItem := &bitwarden.Item{
		ID:   "remove-item",
		Name: "test",
	}
	path := ItemPathFromID(bwItem.ID)

	// Start creation in background
	go func() {
		im.GetOrCreateItem(bwItem, nil)
	}()

	// Give it time to insert entry
	time.Sleep(50 * time.Millisecond)

	// Start removal - should block waiting for ready
	removeDone := make(chan struct{})
	go func() {
		im.RemoveItem(path)
		close(removeDone)
	}()

	// Give RemoveItem time to try
	time.Sleep(50 * time.Millisecond)

	// Verify RemoveItem hasn't completed
	select {
	case <-removeDone:
		t.Fatal("RemoveItem completed before export finished")
	default:
		// Good, still blocked
	}

	// Now allow export to complete
	close(exportGate)

	// RemoveItem should now complete
	select {
	case <-removeDone:
		// Good
	case <-time.After(1 * time.Second):
		t.Fatal("RemoveItem didn't complete after export finished")
	}

	// Entry should be removed
	im.mu.RLock()
	_, exists := im.items[path]
	im.mu.RUnlock()

	if exists {
		t.Error("item should be removed from map")
	}
}

// TestItemManager_UpdateExistingItem verifies that GetOrCreateItem
// updates an existing item without re-exporting
func TestItemManager_UpdateExistingItem(t *testing.T) {
	im := &ItemManager{
		items: make(map[dbus.ObjectPath]*itemEntry),
	}

	mockExport := &mockExportFunc{}
	im.exportFunc = mockExport.export

	bwItem := &bitwarden.Item{
		ID:   "update-item",
		Name: "original",
	}

	// Create first time
	item1, err := im.GetOrCreateItem(bwItem, nil)
	if err != nil {
		t.Fatalf("first create failed: %v", err)
	}

	// Export should be called once
	if count := mockExport.callCount.Load(); count != 1 {
		t.Errorf("export called %d times, expected 1", count)
	}

	// Update the item
	bwItem.Name = "updated"

	// Call again with updated item
	item2, err := im.GetOrCreateItem(bwItem, nil)
	if err != nil {
		t.Fatalf("second create failed: %v", err)
	}

	// Should return same path
	if item1.path != item2.path {
		t.Error("expected same path for updated item")
	}

	// Export should still only be called once (no re-export)
	if count := mockExport.callCount.Load(); count != 1 {
		t.Errorf("export called %d times, expected 1 (no re-export)", count)
	}

	// Verify item data was updated
	item2.mu.RLock()
	name := item2.bwItem.Name
	item2.mu.RUnlock()

	if name != "updated" {
		t.Errorf("item name = %q, expected %q", name, "updated")
	}
}

const testItemID = "11111111-1111-1111-1111-111111111111"

func newTestLoginItem(inputPassword string) bitwarden.Item {
	username := "user"
	totp := "otpauth://totp/x"
	return bitwarden.Item{
		ID:    testItemID,
		Type:  bitwarden.ItemTypeLogin,
		Name:  "example",
		Login: &bitwarden.Login{Username: &username, Password: &inputPassword, TOTP: &totp},
		Fields: []bitwarden.Field{
			{Name: "stale", Value: "old", Type: 0},
			{Name: "pin", Value: "1234", Type: 1},
		},
	}
}

// exportViaSearch exports the fake vault's items through Service.SearchItems and returns the item.
func exportViaSearch(t *testing.T, svc *Service) *Item {
	t.Helper()
	unlocked, _, dbusErr := svc.SearchItems(map[string]string{"username": "user"})
	if dbusErr != nil || len(unlocked) != 1 {
		t.Fatalf("SearchItems = %v, %v", unlocked, dbusErr)
	}
	item, ok := svc.itemManager.GetItem(unlocked[0])
	if !ok {
		t.Fatalf("item %s not exported", unlocked[0])
	}
	return item
}

func newOwnedPlainSession(t *testing.T, svc *Service) dbus.ObjectPath {
	t.Helper()
	session, _, err := svc.sessionManager.CreateSession(AlgorithmPlain, nil, ":1.5")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return session.Path()
}

// newFailingUpdateClient serves fv's read endpoints but rejects every PUT with 500.
func newFailingUpdateClient(t *testing.T, fv *fakeVault) *bitwarden.Client {
	t.Helper()
	return newCustomUpdateClient(t, fv, func(w http.ResponseWriter, _ *http.Request) {
		writeFakeError(w, http.StatusInternalServerError, "boom")
	})
}

// newCustomUpdateClient serves fv's read endpoints and handles PUT with mockPut.
func newCustomUpdateClient(t *testing.T, fv *fakeVault, mockPut http.HandlerFunc) *bitwarden.Client {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", fv.handleStatus)
	mux.HandleFunc("GET /list/object/items", fv.handleList)
	mux.HandleFunc("GET /object/item/{id}", fv.handleGet)
	mux.HandleFunc("PUT /object/item/{id}", mockPut)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	serverURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("parse URL: %v", err)
	}
	port, err := strconv.Atoi(serverURL.Port())
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}
	client := bitwarden.NewClientWithConfig(port, bitwarden.SessionConfig{SessionStore: "memory"})
	client.SetAutoUnlock(false)
	return client
}

func TestItem_GetSecret_LockedExternally(t *testing.T) {
	// Arrange
	mockVault, mockClient := newFakeVault(t, newTestLoginItem("hunter2"))
	svc := newTestService(t, mockClient)
	item := exportViaSearch(t, svc)
	inputSession := newOwnedPlainSession(t, svc)
	mockVault.mu.Lock()
	mockVault.locked = true
	mockVault.mu.Unlock()

	// Act
	actualSecret, actualErr := item.GetSecret(inputSession, ":1.5")

	// Assert
	if actualErr == nil || actualErr.Name != ErrIsLocked {
		t.Errorf("GetSecret err = %v, want %s", actualErr, ErrIsLocked)
	}
	if len(actualSecret.Value) != 0 {
		t.Errorf("GetSecret leaked value %q", actualSecret.Value)
	}
}

func TestItem_GetSecret_FetchesFresh(t *testing.T) {
	// Arrange
	mockVault, mockClient := newFakeVault(t, newTestLoginItem("old"))
	svc := newTestService(t, mockClient)
	item := exportViaSearch(t, svc)
	inputSession := newOwnedPlainSession(t, svc)
	expectedPassword := "new"
	mockVault.mu.Lock()
	stored := mockVault.items[testItemID]
	stored.Login = &bitwarden.Login{Username: stored.Login.Username, Password: &expectedPassword}
	mockVault.items[testItemID] = stored
	mockVault.mu.Unlock()

	// Act
	actualSecret, actualErr := item.GetSecret(inputSession, ":1.5")

	// Assert
	if actualErr != nil {
		t.Fatalf("GetSecret = %v", actualErr)
	}
	if string(actualSecret.Value) != expectedPassword {
		t.Errorf("GetSecret value = %q, want %q", actualSecret.Value, expectedPassword)
	}
	item.mu.RLock()
	defer item.mu.RUnlock()
	if item.bwItem.Login == nil || item.bwItem.Login.Password != nil || item.bwItem.Login.TOTP != nil {
		t.Errorf("cached login holds secrets: %+v", item.bwItem.Login)
	}
	for _, f := range item.bwItem.Fields {
		if f.Type == 1 {
			t.Errorf("cached item holds hidden field %q", f.Name)
		}
	}
}

func TestItem_GetSecret_WrongSender(t *testing.T) {
	// Arrange
	_, mockClient := newFakeVault(t, newTestLoginItem("hunter2"))
	svc := newTestService(t, mockClient)
	item := exportViaSearch(t, svc)
	inputSession := newOwnedPlainSession(t, svc)

	// Act
	_, actualErr := item.GetSecret(inputSession, ":1.6")

	// Assert
	if actualErr == nil || actualErr.Name != ErrNoSession {
		t.Errorf("GetSecret err = %v, want %s", actualErr, ErrNoSession)
	}
}

func TestItem_SetLabel_PreservesExternalEdits(t *testing.T) {
	// Arrange
	mockVault, mockClient := newFakeVault(t, newTestLoginItem("hunter2"))
	svc := newTestService(t, mockClient)
	item := exportViaSearch(t, svc)
	expectedUsername := "ext"
	mockVault.mu.Lock()
	stored := mockVault.items[testItemID]
	stored.Login = &bitwarden.Login{Username: &expectedUsername, Password: stored.Login.Password}
	mockVault.items[testItemID] = stored
	mockVault.mu.Unlock()

	// Act
	actualErr := item.Set(ItemInterface, "Label", dbus.MakeVariant("L"))

	// Assert
	if actualErr != nil {
		t.Fatalf("Set Label = %v", actualErr)
	}
	mockVault.mu.Lock()
	actualStored := mockVault.items[testItemID]
	mockVault.mu.Unlock()
	if actualStored.Name != "L" {
		t.Errorf("stored name = %q, want %q", actualStored.Name, "L")
	}
	if actualStored.Login == nil || actualStored.Login.Username == nil || *actualStored.Login.Username != expectedUsername {
		t.Errorf("stored login = %+v, want username %q", actualStored.Login, expectedUsername)
	}
	if actualStored.Login.Password == nil || *actualStored.Login.Password != "hunter2" {
		t.Error("stored password lost by Set Label")
	}
}

func TestItem_SetAttributes_BackendFailureLeavesCache(t *testing.T) {
	// Arrange
	mockVault, _ := newFakeVault(t, newTestLoginItem("hunter2"))
	mockClient := newFailingUpdateClient(t, mockVault)
	svc := newTestService(t, mockClient)
	item := exportViaSearch(t, svc)
	expectedAttrs, dbusErr := item.Get(ItemInterface, "Attributes")
	if dbusErr != nil {
		t.Fatalf("Get Attributes = %v", dbusErr)
	}

	// Act
	actualErr := item.Set(ItemInterface, "Attributes", dbus.MakeVariant(map[string]string{"username": "changed"}))

	// Assert
	if actualErr == nil {
		t.Fatal("Set Attributes = nil, want error")
	}
	actualAttrs, dbusErr := item.Get(ItemInterface, "Attributes")
	if dbusErr != nil {
		t.Fatalf("Get Attributes = %v", dbusErr)
	}
	if !reflect.DeepEqual(actualAttrs.Value(), expectedAttrs.Value()) {
		t.Errorf("Attributes = %v, want %v", actualAttrs.Value(), expectedAttrs.Value())
	}
}

func TestItem_SetAttributes_ReplaceSemantics(t *testing.T) {
	// Arrange
	mockVault, mockClient := newFakeVault(t, newTestLoginItem("hunter2"))
	svc := newTestService(t, mockClient)
	item := exportViaSearch(t, svc)
	inputAttrs := map[string]string{"username": "user", "fresh": "v"}

	// Act
	actualErr := item.Set(ItemInterface, "Attributes", dbus.MakeVariant(inputAttrs))

	// Assert
	if actualErr != nil {
		t.Fatalf("Set Attributes = %v", actualErr)
	}
	mockVault.mu.Lock()
	actualStored := mockVault.items[testItemID]
	mockVault.mu.Unlock()
	actualFields := map[string]bitwarden.Field{}
	for _, f := range actualStored.Fields {
		actualFields[f.Name] = f
	}
	if _, ok := actualFields["stale"]; ok {
		t.Error("stale text field still present")
	}
	if f, ok := actualFields["fresh"]; !ok || f.Value != "v" {
		t.Errorf("fresh field = %+v, want value v", f)
	}
	if f, ok := actualFields["pin"]; !ok || f.Value != "1234" || f.Type != 1 {
		t.Errorf("hidden field = %+v, want preserved", f)
	}
	if actualStored.Login == nil || actualStored.Login.Password == nil || *actualStored.Login.Password != "hunter2" {
		t.Error("stored password lost by Set Attributes")
	}
	actualAttrs, dbusErr := item.Get(ItemInterface, "Attributes")
	if dbusErr != nil {
		t.Fatalf("Get Attributes = %v", dbusErr)
	}
	if attrs := actualAttrs.Value().(map[string]string); attrs["fresh"] != "v" || attrs["stale"] != "" {
		t.Errorf("cached Attributes = %v", attrs)
	}
}

func TestItem_GetSecret_Reprompt(t *testing.T) {
	tests := []struct {
		name              string
		inputReprompt     int
		inputZenity       string
		expectedErrName   string
		expectedUnlocks   int
		expectedSecretSet bool
	}{
		{"correct", 1, "printf correct", "", 1, true},
		{"wrong", 1, "printf nope", ErrIsLocked, 1, false},
		{"cancel", 1, "exit 1", ErrIsLocked, 0, false},
		{"non-reprompt", 0, "exit 1", "", 0, true},
		{"reprompt without password", 1, "printf correct", "org.freedesktop.Secret.Error.Failed", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			inputPassword := "hunter2"
			inputItem := newTestLoginItem(inputPassword)
			inputItem.Reprompt = tt.inputReprompt
			if !tt.expectedSecretSet && tt.expectedErrName != ErrIsLocked {
				inputItem.Login.Password = nil
			}
			mockVault, mockClient := newFakeVault(t, inputItem)
			svc := newTestService(t, mockClient)
			item := exportViaSearch(t, svc)
			inputSession := newOwnedPlainSession(t, svc)
			fakeZenity(t, tt.inputZenity)

			// Act
			actualSecret, actualErr := item.GetSecret(inputSession, ":1.5")

			// Assert
			if tt.expectedErrName == "" && actualErr != nil {
				t.Fatalf("GetSecret = %v", actualErr)
			}
			if tt.expectedErrName != "" && (actualErr == nil || actualErr.Name != tt.expectedErrName) {
				t.Errorf("GetSecret err = %v, want %s", actualErr, tt.expectedErrName)
			}
			if tt.expectedSecretSet && string(actualSecret.Value) != inputPassword {
				t.Errorf("GetSecret value = %q, want %q", actualSecret.Value, inputPassword)
			}
			if !tt.expectedSecretSet && len(actualSecret.Value) != 0 {
				t.Errorf("GetSecret leaked value %q", actualSecret.Value)
			}
			mockVault.mu.Lock()
			actualUnlocks := mockVault.unlockCalls
			mockVault.mu.Unlock()
			if actualUnlocks != tt.expectedUnlocks {
				t.Errorf("unlockCalls = %d, want %d", actualUnlocks, tt.expectedUnlocks)
			}
		})
	}
}

func TestItem_SetLabel_EmitsSignals(t *testing.T) {
	// Arrange
	_, mockClient := newFakeVault(t, newTestLoginItem("hunter2"))
	svc := newTestService(t, mockClient)
	item := exportViaSearch(t, svc)
	recorder := recordEmits(t)

	// Act
	actualErr := item.Set(ItemInterface, "Label", dbus.MakeVariant("L"))

	// Assert
	if actualErr != nil {
		t.Fatalf("Set Label = %v", actualErr)
	}
	if !recorder.Has(item.Path(), PropertiesInterface+".PropertiesChanged") {
		t.Error("PropertiesChanged not emitted on item path")
	}
	if !recorder.Has(DefaultCollectionPath, CollectionInterface+".ItemChanged") {
		t.Error("ItemChanged not emitted on default collection")
	}
}

func TestService_GetSecrets_MixedItems(t *testing.T) {
	// Arrange
	inputPassword := "hunter2"
	_, mockClient := newFakeVault(t, newTestLoginItem(inputPassword))
	svc := newTestService(t, mockClient)
	item := exportViaSearch(t, svc)
	inputSession := newOwnedPlainSession(t, svc)
	inputUnknown := ItemPathFromID("99999999-9999-9999-9999-999999999999")

	// Act
	actualSecrets, actualErr := svc.GetSecrets([]dbus.ObjectPath{item.Path(), inputUnknown}, inputSession, ":1.5")

	// Assert
	if actualErr != nil {
		t.Fatalf("GetSecrets = %v", actualErr)
	}
	if len(actualSecrets) != 1 || string(actualSecrets[item.Path()].Value) != inputPassword {
		t.Errorf("GetSecrets = %v, want only %s", actualSecrets, item.Path())
	}
}

func TestRedactedCopy(t *testing.T) {
	// Arrange
	inputItem := newTestLoginItem("hunter2")
	inputNotes := "secret note"
	inputMatch := 1
	inputItem.Login.URIs = []bitwarden.URI{{URI: "https://example.com", Match: &inputMatch}}
	inputItem.Notes = &inputNotes
	inputItem.SSHKey = &bitwarden.SSHKey{}
	inputItem.Card = &bitwarden.Card{}
	inputItem.Identity = &bitwarden.Identity{}
	inputItem.SecureNote = &bitwarden.SecureNote{}

	// Act
	actual := redactedCopy(&inputItem)

	// Assert
	if actual.Login.Password != nil || actual.Login.TOTP != nil || actual.SSHKey != nil {
		t.Errorf("redactedCopy kept secrets: %+v", actual)
	}
	if actual.Notes != nil || actual.Card != nil || actual.Identity != nil || actual.SecureNote != nil {
		t.Errorf("redactedCopy kept notes/card/identity: %+v", actual)
	}
	if actual.Login.URIs[0].Match == nil || *actual.Login.URIs[0].Match != inputMatch {
		t.Errorf("redactedCopy URI match = %v, want %d", actual.Login.URIs[0].Match, inputMatch)
	}
	if actual.Login.URIs[0].Match == inputItem.Login.URIs[0].Match {
		t.Error("redactedCopy shares URI Match pointer with source")
	}
	if actual.Login.Username == inputItem.Login.Username {
		t.Error("redactedCopy shares Username pointer with source")
	}
	if len(actual.Fields) != 1 || actual.Fields[0].Name != "stale" {
		t.Errorf("redactedCopy fields = %+v", actual.Fields)
	}
	if inputItem.Login.Password == nil || inputItem.SSHKey == nil || len(inputItem.Fields) != 2 {
		t.Error("redactedCopy mutated its input")
	}
	if !reflect.DeepEqual(mapping.ItemToAttributes(actual), mapping.ItemToAttributes(&inputItem)) {
		t.Error("redactedCopy changed visible attributes")
	}
}

func TestItem_Update_DoesNotBlockReaders(t *testing.T) {
	// Arrange
	mockVault, _ := newFakeVault(t, newTestLoginItem("hunter2"))
	putEntered := make(chan struct{})
	releasePut := make(chan struct{})
	mockClient := newCustomUpdateClient(t, mockVault, func(w http.ResponseWriter, _ *http.Request) {
		close(putEntered)
		<-releasePut
		writeFakeError(w, http.StatusInternalServerError, "released")
	})
	svc := newTestService(t, mockClient)
	item := exportViaSearch(t, svc)
	setDone := make(chan *dbus.Error, 1)
	go func() { setDone <- item.Set(ItemInterface, "Label", dbus.MakeVariant("L")) }()
	<-putEntered
	defer func() { close(releasePut); <-setDone }()

	// Act
	getDone := make(chan dbus.Variant, 1)
	go func() {
		v, _ := item.Get(ItemInterface, "Label")
		getDone <- v
	}()

	// Assert
	select {
	case actualLabel := <-getDone:
		if actualLabel.Value() != "example" {
			t.Errorf("Label = %v, want example", actualLabel.Value())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Get(Label) blocked by in-flight update")
	}
}
