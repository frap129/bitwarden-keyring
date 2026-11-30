package dbus

import (
	"errors"
	"testing"

	"github.com/godbus/dbus/v5"

	"github.com/joe/bitwarden-keyring/internal/bitwarden"
)

func TestService_SetAliasAndCreateCollection(t *testing.T) {
	// Arrange
	_, mockClient := newFakeVault(t)
	svc := newTestService(t, mockClient)

	t.Run("SetAlias default to default collection", func(t *testing.T) {
		// Act
		actualErr := svc.SetAlias("default", DefaultCollectionPath)

		// Assert
		if actualErr != nil {
			t.Fatalf("SetAlias = %v, want nil", actualErr)
		}
	})

	t.Run("SetAlias other alias", func(t *testing.T) {
		// Act
		actualErr := svc.SetAlias("login", DefaultCollectionPath)

		// Assert
		if actualErr == nil || actualErr.Name != ErrNotSupported {
			t.Fatalf("SetAlias = %v, want %q", actualErr, ErrNotSupported)
		}
	})

	t.Run("SetAlias default to other collection", func(t *testing.T) {
		// Act
		actualErr := svc.SetAlias("default", dbus.ObjectPath(CollectionPath+"work"))

		// Assert
		if actualErr == nil || actualErr.Name != ErrNotSupported {
			t.Fatalf("SetAlias = %v, want %q", actualErr, ErrNotSupported)
		}
	})

	t.Run("CreateCollection default alias", func(t *testing.T) {
		// Act
		actualPath, actualPrompt, actualErr := svc.CreateCollection(nil, "default")

		// Assert
		if actualErr != nil {
			t.Fatalf("CreateCollection = %v, want nil", actualErr)
		}
		if actualPath != DefaultCollectionPath || actualPrompt != NoPrompt {
			t.Errorf("CreateCollection = (%q, %q), want (%q, %q)", actualPath, actualPrompt, DefaultCollectionPath, NoPrompt)
		}
	})

	t.Run("CreateCollection other alias", func(t *testing.T) {
		// Act
		_, _, actualErr := svc.CreateCollection(nil, "work")

		// Assert
		if actualErr == nil || actualErr.Name != ErrNotSupported {
			t.Fatalf("CreateCollection = %v, want %q", actualErr, ErrNotSupported)
		}
	})
}

func TestFakeVault_GivenItems_WhenListedThroughTestService_ThenItemsAreExposed(t *testing.T) {
	// Given
	inputItem := bitwarden.Item{ID: "11111111-1111-1111-1111-111111111111", Type: bitwarden.ItemTypeLogin, Name: "example"}
	mockVault, mockClient := newFakeVault(t, inputItem)
	svc := newTestService(t, mockClient)
	coll, ok := svc.collectionManager.GetCollection(DefaultCollectionPath)
	if !ok {
		t.Fatal("default collection missing")
	}

	// When
	actualItems, err := coll.Get(CollectionInterface, "Items")

	// Then
	if err != nil {
		t.Fatalf("Get(Items) = %v", err)
	}
	expectedItems := []dbus.ObjectPath{ItemPathFromID(inputItem.ID)}
	paths, _ := actualItems.Value().([]dbus.ObjectPath)
	if len(paths) != 1 || paths[0] != expectedItems[0] {
		t.Errorf("Items = %v, want %v", paths, expectedItems)
	}
	mockVault.mu.Lock()
	actualListCalls := mockVault.listCalls
	mockVault.mu.Unlock()
	if actualListCalls == 0 {
		t.Error("listCalls = 0, want > 0")
	}
}

func TestFakeVault_GivenLockedVault_WhenUnlocked_ThenItemsAreReachable(t *testing.T) {
	// Given
	inputItem := bitwarden.Item{ID: "11111111-1111-1111-1111-111111111111", Type: bitwarden.ItemTypeLogin, Name: "example"}
	mockVault, mockClient := newFakeVault(t, inputItem)
	mockVault.mu.Lock()
	mockVault.locked = true
	mockVault.mu.Unlock()
	ctx := t.Context()

	// When
	_, lockedErr := mockClient.GetItem(ctx, inputItem.ID)
	_, wrongErr := mockClient.Unlock(ctx, "wrong")
	_, unlockErr := mockClient.Unlock(ctx, "correct")
	actualItem, getErr := mockClient.GetItem(ctx, inputItem.ID)
	created, createErr := mockClient.CreateItem(ctx, bitwarden.CreateItemRequest{Type: bitwarden.ItemTypeLogin, Name: "new"})

	// Then
	if lockedErr == nil {
		t.Error("GetItem while locked = nil error, want error")
	}
	if !errors.Is(wrongErr, bitwarden.ErrInvalidPassword) {
		t.Errorf("Unlock(wrong) = %v, want ErrInvalidPassword", wrongErr)
	}
	if unlockErr != nil || getErr != nil || createErr != nil {
		t.Fatalf("unlock/get/create errors = %v, %v, %v", unlockErr, getErr, createErr)
	}
	if actualItem.Name != inputItem.Name {
		t.Errorf("item name = %q, want %q", actualItem.Name, inputItem.Name)
	}
	if expectedID := "00000000-0000-0000-0000-000000000001"; created.ID != expectedID {
		t.Errorf("created ID = %q, want %q", created.ID, expectedID)
	}
	mockVault.mu.Lock()
	defer mockVault.mu.Unlock()
	if mockVault.unlockCalls != 2 || mockVault.getCalls != 1 {
		t.Errorf("unlockCalls, getCalls = %d, %d, want 2, 1", mockVault.unlockCalls, mockVault.getCalls)
	}
}

func TestEmitPropertiesChanged_RecordsSignalWithoutConnection(t *testing.T) {
	// Arrange
	recorder := recordEmits(t)
	inputPath := DefaultCollectionPath

	// Act
	EmitPropertiesChanged(nil, inputPath, CollectionInterface, map[string]dbus.Variant{"Locked": dbus.MakeVariant(true)})

	// Assert
	if !recorder.Has(inputPath, PropertiesInterface+".PropertiesChanged") {
		t.Error("PropertiesChanged not recorded")
	}
}

func TestPrompt_Dismiss_EmitsCompletedWithoutConnection(t *testing.T) {
	// Arrange
	recorder := recordEmits(t)
	_, mockClient := newFakeVault(t)
	svc := newTestService(t, mockClient)
	prompt, err := svc.promptManager.CreateUnlockPrompt([]dbus.ObjectPath{DefaultCollectionPath}, ":1.1")
	if err != nil {
		t.Fatalf("CreateUnlockPrompt: %v", err)
	}

	// Act
	actualErr := prompt.Dismiss()

	// Assert
	if actualErr != nil {
		t.Fatalf("Dismiss = %v", actualErr)
	}
	if !recorder.Has(prompt.Path(), PromptInterface+".Completed") {
		t.Error("Completed not recorded")
	}
}
