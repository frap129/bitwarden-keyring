package dbus

import (
	"errors"
	"testing"

	"github.com/godbus/dbus/v5"

	"github.com/joe/bitwarden-keyring/internal/bitwarden"
)

func TestToDBusError_IsLocked(t *testing.T) {
	err := toDBusError(bitwarden.ErrVaultLocked)

	if err == nil {
		t.Fatal("toDBusError(ErrVaultLocked) returned nil")
	}

	// Should map to the IsLocked error name
	if err.Name != ErrIsLocked {
		t.Errorf("error name = %q, want %q", err.Name, ErrIsLocked)
	}
}

func TestToDBusError_UserCancelled(t *testing.T) {
	err := toDBusError(bitwarden.ErrUserCancelled)

	if err == nil {
		t.Fatal("toDBusError(ErrUserCancelled) returned nil")
	}

	if err.Name != ErrIsLocked {
		t.Errorf("error name = %q, want %q", err.Name, ErrIsLocked)
	}
	if len(err.Body) != 1 || err.Body[0] != "Prompt was dismissed" {
		t.Errorf("error body = %v, want [Prompt was dismissed]", err.Body)
	}
}

func TestProperties_ErrorNames(t *testing.T) {
	// Arrange
	_, mockClient := newFakeVault(t, bitwarden.Item{ID: "11111111-1111-1111-1111-111111111111", Type: bitwarden.ItemTypeLogin, Name: "example"})
	svc := newTestService(t, mockClient)
	coll, ok := svc.collectionManager.GetCollection(DefaultCollectionPath)
	if !ok {
		t.Fatal("default collection missing")
	}
	items, err := mockClient.ListItems(t.Context())
	if err != nil || len(items) != 1 {
		t.Fatalf("ListItems = %v, %v", items, err)
	}
	item, err := svc.itemManager.GetOrCreateItem(&items[0], coll)
	if err != nil {
		t.Fatalf("GetOrCreateItem: %v", err)
	}
	inputValue := dbus.MakeVariant("value")

	tests := []struct {
		name     string
		act      func() *dbus.Error
		expected string
	}{
		{"service get unknown interface", func() *dbus.Error { _, e := svc.Get("x", "Collections"); return e }, ErrUnknownInterface},
		{"service get unknown property", func() *dbus.Error { _, e := svc.Get(ServiceInterface, "Nope"); return e }, ErrUnknownProperty},
		{"service getall unknown interface", func() *dbus.Error { _, e := svc.GetAll("x"); return e }, ErrUnknownInterface},
		{"service set unknown interface", func() *dbus.Error { return svc.Set("x", "Collections", inputValue) }, ErrUnknownInterface},
		{"service set read-only", func() *dbus.Error { return svc.Set(ServiceInterface, "Collections", inputValue) }, ErrPropertyReadOnly},
		{"service set unknown property", func() *dbus.Error { return svc.Set(ServiceInterface, "Nope", inputValue) }, ErrUnknownProperty},
		{"collection get unknown interface", func() *dbus.Error { _, e := coll.Get("x", "Label"); return e }, ErrUnknownInterface},
		{"collection get unknown property", func() *dbus.Error { _, e := coll.Get(CollectionInterface, "Nope"); return e }, ErrUnknownProperty},
		{"collection getall unknown interface", func() *dbus.Error { _, e := coll.GetAll("x"); return e }, ErrUnknownInterface},
		{"collection set unknown interface", func() *dbus.Error { return coll.Set("x", "Label", inputValue) }, ErrUnknownInterface},
		{"collection set read-only", func() *dbus.Error { return coll.Set(CollectionInterface, "Locked", inputValue) }, ErrPropertyReadOnly},
		{"collection set unknown property", func() *dbus.Error { return coll.Set(CollectionInterface, "Nope", inputValue) }, ErrUnknownProperty},
		{"collection set wrong type", func() *dbus.Error { return coll.Set(CollectionInterface, "Label", dbus.MakeVariant(1)) }, ErrInvalidArgs},
		{"item get unknown interface", func() *dbus.Error { _, e := item.Get("x", "Label"); return e }, ErrUnknownInterface},
		{"item get unknown property", func() *dbus.Error { _, e := item.Get(ItemInterface, "Nope"); return e }, ErrUnknownProperty},
		{"item getall unknown interface", func() *dbus.Error { _, e := item.GetAll("x"); return e }, ErrUnknownInterface},
		{"item set unknown interface", func() *dbus.Error { return item.Set("x", "Label", inputValue) }, ErrUnknownInterface},
		{"item set read-only", func() *dbus.Error { return item.Set(ItemInterface, "Created", inputValue) }, ErrPropertyReadOnly},
		{"item set unknown property", func() *dbus.Error { return item.Set(ItemInterface, "Nope", inputValue) }, ErrUnknownProperty},
		{"item set label wrong type", func() *dbus.Error { return item.Set(ItemInterface, "Label", dbus.MakeVariant(1)) }, ErrInvalidArgs},
		{"item set attributes wrong type", func() *dbus.Error { return item.Set(ItemInterface, "Attributes", dbus.MakeVariant(1)) }, ErrInvalidArgs},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Act
			actualErr := tt.act()

			// Assert
			if actualErr == nil {
				t.Fatalf("error = nil, want %q", tt.expected)
			}
			if actualErr.Name != tt.expected {
				t.Errorf("error name = %q, want %q", actualErr.Name, tt.expected)
			}
		})
	}
}

func TestToDBusError_DefaultError(t *testing.T) {
	customErr := errors.New("some other error")
	err := toDBusError(customErr)

	if err == nil {
		t.Fatal("toDBusError(customErr) returned nil")
	}

	// Should return a generic "backend error" message
	if len(err.Body) == 0 {
		t.Error("error body is empty")
	}

	// Should not contain the original error message in name
	if err.Name == "" {
		t.Error("error name is empty")
	}
}

func TestToDBusError_Nil(t *testing.T) {
	// Nil error should return nil
	err := toDBusError(nil)
	if err != nil {
		t.Errorf("toDBusError(nil) = %v, want nil", err)
	}
}

func TestToDBusError_APIError(t *testing.T) {
	apiErr := &bitwarden.APIError{
		StatusCode: 401,
		Path:       "/unlock",
	}

	err := toDBusError(apiErr)

	if err == nil {
		t.Fatal("toDBusError(APIError) returned nil")
	}

	// Should return a generic backend error, not the original error
	if err.Name == "" {
		t.Error("error name is empty")
	}

	// Body should not contain sensitive info
	if len(err.Body) > 0 {
		if errMsg, ok := err.Body[0].(string); ok {
			if errMsg != "backend error" {
				t.Errorf("error message = %q, want %q", errMsg, "backend error")
			}
		}
	}
}
