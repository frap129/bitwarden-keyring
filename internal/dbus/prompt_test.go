package dbus

import (
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

func hasPrompt(pm *PromptManager, path dbus.ObjectPath) bool {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	_, ok := pm.prompts[path]
	return ok
}

func mustCreatePrompt(t *testing.T, pm *PromptManager, owner string) *Prompt {
	t.Helper()
	prompt, err := pm.CreateUnlockPrompt([]dbus.ObjectPath{DefaultCollectionPath}, owner)
	if err != nil {
		t.Fatalf("CreateUnlockPrompt: %v", err)
	}
	return prompt
}

func mustCreateSession(t *testing.T, sm *SessionManager, owner string) *Session {
	t.Helper()
	session, _, err := sm.CreateSession(AlgorithmPlain, nil, owner)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return session
}

func TestRemovePromptsOwnedBy(t *testing.T) {
	// Arrange
	recorder := recordEmits(t)
	_, mockClient := newFakeVault(t)
	svc := newTestService(t, mockClient)
	promptA := mustCreatePrompt(t, svc.promptManager, ":1.A")
	promptB := mustCreatePrompt(t, svc.promptManager, ":1.B")

	// Act
	svc.promptManager.RemovePromptsOwnedBy(":1.A")

	// Assert
	if hasPrompt(svc.promptManager, promptA.Path()) {
		t.Error("prompt owned by :1.A still registered")
	}
	if !hasPrompt(svc.promptManager, promptB.Path()) {
		t.Error("prompt owned by :1.B was removed")
	}
	if recorder.Has(promptA.Path(), PromptInterface+".Completed") {
		t.Error("removed prompt emitted Completed")
	}
}

func TestPrompt_DismissRemovesAndIsIdempotent(t *testing.T) {
	// Arrange
	_, mockClient := newFakeVault(t)
	svc := newTestService(t, mockClient)
	prompt := mustCreatePrompt(t, svc.promptManager, testOwner)

	// Act
	actualFirst := prompt.Dismiss()
	actualSecond := prompt.Dismiss()

	// Assert
	if actualFirst != nil || actualSecond != nil {
		t.Errorf("Dismiss = %v, %v; want nil, nil", actualFirst, actualSecond)
	}
	if hasPrompt(svc.promptManager, prompt.Path()) {
		t.Error("dismissed prompt still registered")
	}
}

func TestPrompt_UnlockCompletes(t *testing.T) {
	// Arrange
	_, mockClient := newFakeVault(t)
	svc := newTestService(t, mockClient)
	prompt := mustCreatePrompt(t, svc.promptManager, testOwner)

	// Act
	actualErr := prompt.Prompt("")

	// Assert
	if actualErr != nil {
		t.Fatalf("Prompt = %v", actualErr)
	}
	deadline := time.Now().Add(2 * time.Second)
	for hasPrompt(svc.promptManager, prompt.Path()) {
		if time.Now().After(deadline) {
			t.Fatal("prompt not removed within 2s")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestHandleNameOwnerChanged(t *testing.T) {
	// Given sessions and prompts owned by two peers
	_, mockClient := newFakeVault(t)
	svc := newTestService(t, mockClient)
	session7 := mustCreateSession(t, svc.sessionManager, ":1.7")
	session8 := mustCreateSession(t, svc.sessionManager, ":1.8")
	prompt7 := mustCreatePrompt(t, svc.promptManager, ":1.7")
	prompt8 := mustCreatePrompt(t, svc.promptManager, ":1.8")

	// When unrelated name changes and an owner hand-off occur
	svc.handleNameOwnerChanged("org.x", "", ":1.9")
	svc.handleNameOwnerChanged(":1.8", ":1.8", ":1.9")

	// Then nothing is removed
	if actual := svc.sessionManager.SessionCount(); actual != 2 {
		t.Fatalf("SessionCount after no-op changes = %d; want 2", actual)
	}
	if !hasPrompt(svc.promptManager, prompt7.Path()) || !hasPrompt(svc.promptManager, prompt8.Path()) {
		t.Fatal("prompt removed by no-op change")
	}

	// When :1.7 disconnects
	svc.handleNameOwnerChanged(":1.7", ":1.7", "")

	// Then only :1.8's objects remain
	if _, ok := svc.sessionManager.GetSession(session7.Path()); ok {
		t.Error(":1.7 session still present")
	}
	if _, ok := svc.sessionManager.GetSession(session8.Path()); !ok {
		t.Error(":1.8 session removed")
	}
	if hasPrompt(svc.promptManager, prompt7.Path()) {
		t.Error(":1.7 prompt still present")
	}
	if !hasPrompt(svc.promptManager, prompt8.Path()) {
		t.Error(":1.8 prompt removed")
	}
}

func TestHandleSignal_IgnoresForgedAndMalformed(t *testing.T) {
	// Arrange
	_, mockClient := newFakeVault(t)
	svc := newTestService(t, mockClient)
	mustCreateSession(t, svc.sessionManager, ":1.7")
	prompt := mustCreatePrompt(t, svc.promptManager, ":1.7")
	inputBody := []any{":1.7", ":1.7", ""}
	tests := []struct {
		name string
		sig  *dbus.Signal
	}{
		{"forged sender", &dbus.Signal{Sender: ":1.99", Path: "/org/freedesktop/DBus", Name: "org.freedesktop.DBus.NameOwnerChanged", Body: inputBody}},
		{"wrong path", &dbus.Signal{Sender: "org.freedesktop.DBus", Path: "/evil", Name: "org.freedesktop.DBus.NameOwnerChanged", Body: inputBody}},
		{"wrong member", &dbus.Signal{Sender: "org.freedesktop.DBus", Path: "/org/freedesktop/DBus", Name: "org.freedesktop.DBus.NameLost", Body: inputBody}},
		{"short body", &dbus.Signal{Sender: "org.freedesktop.DBus", Path: "/org/freedesktop/DBus", Name: "org.freedesktop.DBus.NameOwnerChanged", Body: []any{":1.7"}}},
		{"wrong types", &dbus.Signal{Sender: "org.freedesktop.DBus", Path: "/org/freedesktop/DBus", Name: "org.freedesktop.DBus.NameOwnerChanged", Body: []any{1, 2, 3}}},
		{"nil body", &dbus.Signal{Sender: "org.freedesktop.DBus", Path: "/org/freedesktop/DBus", Name: "org.freedesktop.DBus.NameOwnerChanged"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Act
			svc.handleSignal(tt.sig)

			// Assert
			if actual := svc.sessionManager.SessionCount(); actual != 1 {
				t.Errorf("SessionCount = %d; want 1", actual)
			}
			if !hasPrompt(svc.promptManager, prompt.Path()) {
				t.Error("prompt removed")
			}
		})
	}
}

func TestHandleSignal_GenuineDisconnectCleansUp(t *testing.T) {
	// Given a session and prompt owned by :1.7
	_, mockClient := newFakeVault(t)
	svc := newTestService(t, mockClient)
	mustCreateSession(t, svc.sessionManager, ":1.7")
	prompt := mustCreatePrompt(t, svc.promptManager, ":1.7")

	// When the bus daemon reports :1.7 gone
	svc.handleSignal(&dbus.Signal{
		Sender: "org.freedesktop.DBus", Path: "/org/freedesktop/DBus",
		Name: "org.freedesktop.DBus.NameOwnerChanged", Body: []any{":1.7", ":1.7", ""},
	})

	// Then its session and prompt are gone
	if actual := svc.sessionManager.SessionCount(); actual != 0 {
		t.Errorf("SessionCount = %d; want 0", actual)
	}
	if hasPrompt(svc.promptManager, prompt.Path()) {
		t.Error("prompt still registered")
	}
}

func TestPrompt_AfterRemovalDoesNotStartUnlock(t *testing.T) {
	// Arrange
	mockVault, mockClient := newFakeVault(t)
	svc := newTestService(t, mockClient)
	prompt := mustCreatePrompt(t, svc.promptManager, testOwner)
	svc.promptManager.RemovePromptsOwnedBy(testOwner)

	// Act
	actualErr := prompt.Prompt("")

	// Assert
	if actualErr != nil {
		t.Fatalf("Prompt = %v", actualErr)
	}
	time.Sleep(100 * time.Millisecond)
	mockVault.mu.Lock()
	actualListCalls := mockVault.listCalls
	mockVault.mu.Unlock()
	if actualListCalls != 0 {
		t.Errorf("listCalls = %d; want 0", actualListCalls)
	}
	prompt.mu.Lock()
	actualCancel := prompt.cancel
	prompt.mu.Unlock()
	if actualCancel != nil {
		t.Error("unlock was started for a removed prompt")
	}
}
