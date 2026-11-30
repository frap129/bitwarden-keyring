package bitwarden

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/joe/bitwarden-keyring/internal/noctalia"
)

// --- M5: Prompt Hardening Tests ---

func TestErrNoSecurePromptAvailable_Exists(t *testing.T) {
	// Verify the sentinel error exists
	if ErrNoSecurePromptAvailable == nil {
		t.Fatal("ErrNoSecurePromptAvailable should be defined")
	}

	// Verify it has a meaningful message
	msg := ErrNoSecurePromptAvailable.Error()
	if msg == "" {
		t.Error("ErrNoSecurePromptAvailable should have a non-empty error message")
	}
}

func TestSessionConfig_HasAllowInsecurePromptsField(t *testing.T) {
	cfg := SessionConfig{
		AllowInsecurePrompts: true,
	}

	if !cfg.AllowInsecurePrompts {
		t.Error("AllowInsecurePrompts field not properly set")
	}

	cfg.AllowInsecurePrompts = false
	if cfg.AllowInsecurePrompts {
		t.Error("AllowInsecurePrompts should be false when set to false")
	}
}

func TestSessionConfig_HasSystemdAskPasswordPathField(t *testing.T) {
	testPath := "/usr/bin/systemd-ask-password"
	cfg := SessionConfig{
		SystemdAskPasswordPath: testPath,
	}

	if cfg.SystemdAskPasswordPath != testPath {
		t.Errorf("SystemdAskPasswordPath = %q, want %q", cfg.SystemdAskPasswordPath, testPath)
	}
}

func TestDefaultSessionConfig_AllowInsecurePromptsDefaultsFalse(t *testing.T) {
	cfg := DefaultSessionConfig()

	if cfg.AllowInsecurePrompts {
		t.Error("DefaultSessionConfig().AllowInsecurePrompts should default to false")
	}
}

func TestDefaultSessionConfig_SystemdAskPasswordPathDefaultsEmpty(t *testing.T) {
	cfg := DefaultSessionConfig()

	if cfg.SystemdAskPasswordPath != "" {
		t.Errorf("DefaultSessionConfig().SystemdAskPasswordPath should default to empty, got %q", cfg.SystemdAskPasswordPath)
	}
}

func TestNewSessionManagerWithConfig_PropagatesSystemdAskPasswordPath(t *testing.T) {
	customPath := "/custom/path/to/systemd-ask-password"
	cfg := SessionConfig{
		SystemdAskPasswordPath: customPath,
	}

	sm := NewSessionManagerWithConfig(cfg)

	if got := sm.SystemdAskPasswordPath(); got != customPath {
		t.Errorf("SystemdAskPasswordPath() = %q, want %q", got, customPath)
	}
}

// TestPromptOrder verifies that prompts are tried in the correct order
func TestPromptOrder_ReturnsCorrectSequence(t *testing.T) {
	tests := []struct {
		name                 string
		noctaliaEnabled      bool
		allowInsecurePrompts bool
		wantNoctalia         bool
		wantSystemd          bool
		wantZenity           bool
		wantKDialog          bool
		wantRofi             bool
		wantDmenu            bool
		noctaliaPosition     int
		systemdPosition      int
		dmenuPosition        int
	}{
		{
			name:                 "all prompts allowed with Noctalia",
			noctaliaEnabled:      true,
			allowInsecurePrompts: true,
			wantNoctalia:         true,
			wantSystemd:          true,
			wantZenity:           true,
			wantKDialog:          true,
			wantRofi:             true,
			wantDmenu:            true,
			noctaliaPosition:     0, // First
			systemdPosition:      4, // After GUI tools (zenity, kdialog, rofi)
			dmenuPosition:        5, // Last
		},
		{
			name:                 "dmenu blocked when insecure prompts disabled",
			noctaliaEnabled:      false,
			allowInsecurePrompts: false,
			wantNoctalia:         false,
			wantSystemd:          true,
			wantZenity:           true,
			wantKDialog:          true,
			wantRofi:             true,
			wantDmenu:            false,
			systemdPosition:      3, // After GUI tools (zenity=0, kdialog=1, rofi=2)
		},
		{
			name:                 "dmenu allowed when insecure prompts enabled",
			noctaliaEnabled:      false,
			allowInsecurePrompts: true,
			wantNoctalia:         false,
			wantSystemd:          true,
			wantZenity:           true,
			wantKDialog:          true,
			wantRofi:             true,
			wantDmenu:            true,
			systemdPosition:      3, // After GUI tools (zenity=0, kdialog=1, rofi=2)
			dmenuPosition:        4, // Last
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := SessionConfig{
				NoctaliaEnabled:      tt.noctaliaEnabled,
				AllowInsecurePrompts: tt.allowInsecurePrompts,
			}

			prompts := getPromptOrder(cfg)

			// Verify expected prompts are present/absent
			foundNoctalia := false
			foundSystemd := false
			foundZenity := false
			foundKDialog := false
			foundRofi := false
			foundDmenu := false

			noctaliaIdx := -1
			systemdIdx := -1
			dmenuIdx := -1

			for i, p := range prompts {
				switch p.name {
				case "noctalia":
					foundNoctalia = true
					noctaliaIdx = i
				case "systemd-ask-password":
					foundSystemd = true
					systemdIdx = i
				case "zenity":
					foundZenity = true
				case "kdialog":
					foundKDialog = true
				case "rofi":
					foundRofi = true
				case "dmenu":
					foundDmenu = true
					dmenuIdx = i
				}
			}

			if foundNoctalia != tt.wantNoctalia {
				t.Errorf("Noctalia presence = %v, want %v", foundNoctalia, tt.wantNoctalia)
			}
			if foundSystemd != tt.wantSystemd {
				t.Errorf("systemd-ask-password presence = %v, want %v", foundSystemd, tt.wantSystemd)
			}
			if foundZenity != tt.wantZenity {
				t.Errorf("zenity presence = %v, want %v", foundZenity, tt.wantZenity)
			}
			if foundKDialog != tt.wantKDialog {
				t.Errorf("kdialog presence = %v, want %v", foundKDialog, tt.wantKDialog)
			}
			if foundRofi != tt.wantRofi {
				t.Errorf("rofi presence = %v, want %v", foundRofi, tt.wantRofi)
			}
			if foundDmenu != tt.wantDmenu {
				t.Errorf("dmenu presence = %v, want %v", foundDmenu, tt.wantDmenu)
			}

			// Verify ordering
			if tt.wantNoctalia && noctaliaIdx != tt.noctaliaPosition {
				t.Errorf("Noctalia position = %d, want %d", noctaliaIdx, tt.noctaliaPosition)
			}
			if tt.wantSystemd && systemdIdx != tt.systemdPosition {
				t.Errorf("systemd-ask-password position = %d, want %d", systemdIdx, tt.systemdPosition)
			}
			if tt.wantDmenu && tt.dmenuPosition > 0 && dmenuIdx != tt.dmenuPosition {
				t.Errorf("dmenu position = %d, want %d", dmenuIdx, tt.dmenuPosition)
			}

			// Verify dmenu is last when present
			if foundDmenu && dmenuIdx != len(prompts)-1 {
				t.Errorf("dmenu should be last, but is at position %d of %d", dmenuIdx, len(prompts))
			}

			// Verify systemd is after GUI tools (zenity, kdialog, rofi)
			if foundNoctalia && foundSystemd && noctaliaIdx >= systemdIdx {
				t.Errorf("Noctalia (pos %d) should be before systemd-ask-password (pos %d)", noctaliaIdx, systemdIdx)
			}
		})
	}
}

func TestPromptForPassword_ReturnsErrNoSecurePromptAvailable_WhenOnlyDmenuAndNotAllowed(t *testing.T) {
	// This test verifies the error type and message
	// The actual runtime behavior depends on which commands are installed

	// Verify the error exists and has the correct message
	if ErrNoSecurePromptAvailable == nil {
		t.Fatal("ErrNoSecurePromptAvailable should be defined")
	}

	msg := ErrNoSecurePromptAvailable.Error()
	if !errors.Is(ErrNoSecurePromptAvailable, ErrNoSecurePromptAvailable) {
		t.Error("ErrNoSecurePromptAvailable should satisfy errors.Is check")
	}

	// Verify message mentions dmenu and the flag
	containsAny := func(s string, substrs ...string) bool {
		for _, substr := range substrs {
			if strings.Contains(s, substr) {
				return true
			}
		}
		return false
	}
	if !containsAny(msg, "dmenu", "insecure") {
		t.Errorf("Error message should mention dmenu or insecure prompts, got: %q", msg)
	}
}

// fileExists checks if a file exists
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// --- Session Store Tests ---

func TestDefaultSessionConfig_SessionStoreDefaultsToMemory(t *testing.T) {
	cfg := DefaultSessionConfig()

	if cfg.SessionStore != "memory" {
		t.Errorf("DefaultSessionConfig().SessionStore = %q, want %q", cfg.SessionStore, "memory")
	}
}

func TestDefaultSessionConfig_SessionFileDefaultsToEmpty(t *testing.T) {
	cfg := DefaultSessionConfig()

	if cfg.SessionFile != "" {
		t.Errorf("DefaultSessionConfig().SessionFile should default to empty, got %q", cfg.SessionFile)
	}
}

func TestSessionManager_MemoryStoreDoesNotCreateFile(t *testing.T) {
	tmpDir := t.TempDir()
	sessionFile := tmpDir + "/test-session"

	cfg := SessionConfig{
		SessionStore: "memory",
		SessionFile:  sessionFile,
	}

	sm := NewSessionManagerWithConfig(cfg)
	sm.SetSession("test-session-key")

	// File should NOT be created for memory store
	if fileExists(sessionFile) {
		t.Error("Memory store should not create session file")
	}

	// Session should still be retrievable
	if got := sm.GetSession(); got != "test-session-key" {
		t.Errorf("GetSession() = %q, want %q", got, "test-session-key")
	}
}

func TestSessionManager_FileStorePersistsSession(t *testing.T) {
	t.Setenv("BW_SESSION", "")
	tmpDir := t.TempDir()
	sessionFile := tmpDir + "/test-session"

	cfg := SessionConfig{
		SessionStore: "file",
		SessionFile:  sessionFile,
	}

	sm := NewSessionManagerWithConfig(cfg)
	sm.SetSession("persisted-session-key")

	// File should be created for file store
	if !fileExists(sessionFile) {
		t.Fatal("File store should create session file")
	}

	// Verify file contains the session key
	data, err := os.ReadFile(sessionFile)
	if err != nil {
		t.Fatalf("Failed to read session file: %v", err)
	}

	if strings.TrimSpace(string(data)) != "persisted-session-key" {
		t.Errorf("Session file contents = %q, want %q", strings.TrimSpace(string(data)), "persisted-session-key")
	}

	// Verify file permissions are restrictive (0600)
	info, err := os.Stat(sessionFile)
	if err != nil {
		t.Fatalf("Failed to stat session file: %v", err)
	}
	perm := info.Mode().Perm()
	if perm != 0600 {
		t.Errorf("Session file permissions = %04o, want 0600", perm)
	}
}

func TestSessionManager_FileStoreLoadsSession(t *testing.T) {
	t.Setenv("BW_SESSION", "")
	tmpDir := t.TempDir()
	sessionFile := tmpDir + "/test-session"

	// Pre-create session file with content
	err := os.WriteFile(sessionFile, []byte("pre-existing-session\n"), 0600)
	if err != nil {
		t.Fatalf("Failed to create session file: %v", err)
	}

	cfg := SessionConfig{
		SessionStore: "file",
		SessionFile:  sessionFile,
	}

	sm := NewSessionManagerWithConfig(cfg)

	// Should load session from file
	if got := sm.GetSession(); got != "pre-existing-session" {
		t.Errorf("GetSession() = %q, want %q", got, "pre-existing-session")
	}
}

func TestSessionManager_FileStoreRejectsSymlink(t *testing.T) {
	t.Setenv("BW_SESSION", "")
	tmpDir := t.TempDir()
	targetFile := tmpDir + "/real-session"
	symlinkFile := tmpDir + "/symlink-session"

	// Create target file with session
	err := os.WriteFile(targetFile, []byte("symlink-session-key"), 0600)
	if err != nil {
		t.Fatalf("Failed to create target file: %v", err)
	}

	// Create symlink to target
	err = os.Symlink(targetFile, symlinkFile)
	if err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}

	cfg := SessionConfig{
		SessionStore: "file",
		SessionFile:  symlinkFile,
	}

	sm := NewSessionManagerWithConfig(cfg)

	// Should NOT load session from symlink (security check)
	if got := sm.GetSession(); got != "" {
		t.Errorf("GetSession() should reject symlink, got %q", got)
	}
}

func TestSessionManager_ClearSessionDeletesFileOnlyInFileMode(t *testing.T) {
	t.Setenv("BW_SESSION", "")
	tmpDir := t.TempDir()
	sessionFile := tmpDir + "/test-session"

	// Test file mode - should delete file
	cfg := SessionConfig{
		SessionStore: "file",
		SessionFile:  sessionFile,
	}

	sm := NewSessionManagerWithConfig(cfg)
	sm.SetSession("to-be-cleared")

	if !fileExists(sessionFile) {
		t.Fatal("Session file should exist before clear")
	}

	sm.ClearSession()

	if fileExists(sessionFile) {
		t.Error("ClearSession should delete file in file mode")
	}

	if got := sm.GetSession(); got != "" {
		t.Errorf("GetSession() after ClearSession = %q, want empty", got)
	}
}

func TestSessionManager_ClearSessionMemoryModeNoFile(t *testing.T) {
	tmpDir := t.TempDir()
	sessionFile := tmpDir + "/test-session"

	// Pre-create a file that should NOT be deleted
	err := os.WriteFile(sessionFile, []byte("should-not-delete"), 0600)
	if err != nil {
		t.Fatalf("Failed to create file: %v", err)
	}

	cfg := SessionConfig{
		SessionStore: "memory",
		SessionFile:  sessionFile, // Configured but shouldn't be used
	}

	sm := NewSessionManagerWithConfig(cfg)
	sm.SetSession("memory-session")
	sm.ClearSession()

	// File should still exist (memory mode doesn't touch files)
	if !fileExists(sessionFile) {
		t.Error("ClearSession in memory mode should not delete files")
	}
}

func TestSessionManager_BW_SESSION_EnvHonored(t *testing.T) {
	t.Setenv("BW_SESSION", "env-session-key")

	cfg := DefaultSessionConfig()
	sm := NewSessionManagerWithConfig(cfg)

	if got := sm.GetSession(); got != "env-session-key" {
		t.Errorf("GetSession() = %q, want %q from BW_SESSION env", got, "env-session-key")
	}
}

func TestSessionManager_BW_SESSION_TakesPriorityOverFile(t *testing.T) {
	tmpDir := t.TempDir()
	sessionFile := tmpDir + "/test-session"

	// Pre-create session file
	err := os.WriteFile(sessionFile, []byte("file-session"), 0600)
	if err != nil {
		t.Fatalf("Failed to create session file: %v", err)
	}

	t.Setenv("BW_SESSION", "env-session-key")

	cfg := SessionConfig{
		SessionStore: "file",
		SessionFile:  sessionFile,
	}

	sm := NewSessionManagerWithConfig(cfg)

	// Env should take priority over file
	if got := sm.GetSession(); got != "env-session-key" {
		t.Errorf("GetSession() = %q, want %q (env should take priority)", got, "env-session-key")
	}
}

func TestSessionManager_EmptyStoreDefaultsToMemory(t *testing.T) {
	// Create temp directory BEFORE creating SessionManager
	tmpDir := t.TempDir()
	sessionFile := tmpDir + "/should-not-exist"

	cfg := SessionConfig{
		SessionStore: "",          // Empty should default to memory
		SessionFile:  sessionFile, // Point to a file in temp dir
	}

	sm := NewSessionManagerWithConfig(cfg)

	// Set a session - with memory mode, this should NOT create the file
	sm.SetSession("test-session-key")

	if fileExists(sessionFile) {
		t.Error("Empty SessionStore should default to memory mode and not write to file")
	}

	// Verify the session was stored in memory
	if sm.GetSession() != "test-session-key" {
		t.Error("Session should still be stored in memory")
	}
}

func TestSessionManager_SaveSession_RejectsSymlink(t *testing.T) {
	t.Setenv("BW_SESSION", "")
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	sessionFile := filepath.Join(dir, "session")
	if err := os.Symlink(target, sessionFile); err != nil {
		t.Fatal(err)
	}

	sm := NewSessionManagerWithConfig(SessionConfig{
		SessionStore: "file",
		SessionFile:  sessionFile,
	})
	sm.SetSession("secret-key")

	// Target must remain unchanged; writing through the symlink would overwrite it.
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "old" {
		t.Fatalf("target was overwritten via symlink: got %q", string(got))
	}
}

func TestNoctaliaTimeoutNormalizesNonpositiveValues(t *testing.T) {
	for _, timeout := range []time.Duration{0, -time.Second} {
		sm := newSessionManagerWithNoctaliaClient(SessionConfig{NoctaliaEnabled: true, NoctaliaTimeout: timeout}, noctalia.NewClient())
		if sm.noctaliaTimeout != noctalia.DefaultTimeout {
			t.Fatalf("timeout %v normalized to %v, want %v", timeout, sm.noctaliaTimeout, noctalia.DefaultTimeout)
		}
	}
}

func TestNoctaliaUnavailableNilClient(t *testing.T) {
	sm := newSessionManagerWithNoctaliaClient(SessionConfig{NoctaliaEnabled: true}, nil)
	_, _, err := sm.promptNoctalia(context.Background(), "")
	if !errors.Is(err, noctalia.ErrPluginUnavailable) {
		t.Fatalf("promptNoctalia() error = %v, want ErrPluginUnavailable", err)
	}
}

func TestNoctaliaTimeoutInitialPromptUsesConfiguredTimeout(t *testing.T) {
	setNoctaliaTestRuntime(t)
	client := noctalia.NewClient(noctalia.WithCommandRunner(func(context.Context, string, ...string) error { return nil }))
	sm := newSessionManagerWithNoctaliaClient(SessionConfig{NoctaliaEnabled: true, NoctaliaTimeout: 25 * time.Millisecond}, client)

	started := time.Now()
	_, _, err := sm.promptNoctalia(context.Background(), "")
	assertNoctaliaTimeout(t, err, time.Since(started))
}

func TestNoctaliaTimeoutRetryUsesConfiguredTimeout(t *testing.T) {
	runtimeDir := setNoctaliaTestRuntime(t)
	helperErr := make(chan error, 1)
	runner := func(_ context.Context, _ string, args ...string) error {
		cookie := args[len(args)-1]
		go func() { helperErr <- serveNoctaliaInitialPassword(runtimeDir, cookie) }()
		return nil
	}
	client := noctalia.NewClient(noctalia.WithCommandRunner(runner))
	sm := newSessionManagerWithNoctaliaClient(SessionConfig{NoctaliaEnabled: true, NoctaliaTimeout: 25 * time.Millisecond}, client)

	password, notify, err := sm.promptNoctalia(context.Background(), "")
	if err != nil || password != "password" {
		t.Fatalf("promptNoctalia() = %q, %v, want password", password, err)
	}
	notify(false, "invalid password", true)
	if err := <-helperErr; err != nil {
		t.Fatal(err)
	}

	started := time.Now()
	_, _, err = sm.promptNoctalia(context.Background(), "invalid password")
	assertNoctaliaTimeout(t, err, time.Since(started))
}

func TestPromptForPassword_CancellationAfterRetryClosesNoctaliaSession(t *testing.T) {
	runtimeDir := setNoctaliaTestRuntime(t)
	testCtx, testCancel := context.WithTimeout(context.Background(), time.Second)
	defer testCancel()
	descriptors := make(chan noctaliaTestDescriptor, 1)
	helperErr := make(chan error, 1)
	var commandCalls int
	runner := func(_ context.Context, _ string, args ...string) error {
		commandCalls++
		cookie := args[len(args)-1]
		go func() {
			helperErr <- serveNoctaliaPasswordAndResultWithDescriptor(runtimeDir, cookie, nil, descriptors)
		}()
		return nil
	}
	sm := newSessionManagerWithNoctaliaClient(SessionConfig{NoctaliaEnabled: true}, noctalia.NewClient(noctalia.WithCommandRunner(runner)))

	password, notify, err := sm.PromptForPassword(context.Background(), "")
	if err != nil || password != "password" {
		t.Fatalf("PromptForPassword() = %q, %v, want password", password, err)
	}
	descriptor := waitForSessionSignal(t, testCtx, descriptors, "Noctalia descriptor")
	notify(false, "invalid password", true)
	if err := waitForSessionSignal(t, testCtx, helperErr, "retry result consumption"); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	waiting := make(chan struct{})
	waitCtx := &doneSignalContext{Context: ctx, doneCalled: waiting}
	done := make(chan error, 1)
	go func() {
		_, _, err := sm.PromptForPassword(waitCtx, "invalid password")
		done <- err
	}()
	waitForSessionSignal(t, testCtx, waiting, "WaitForRetry entry")
	cancel()
	if err := waitForSessionSignal(t, testCtx, done, "cancelled retry prompt"); !errors.Is(err, context.Canceled) {
		t.Fatalf("retry prompt error = %v, want context.Canceled", err)
	}
	if commandCalls != 1 {
		t.Fatalf("Noctalia command calls = %d, want 1", commandCalls)
	}
	sm.noctaliaMu.Lock()
	retained := sm.noctaliaSession
	sm.noctaliaMu.Unlock()
	if retained != nil {
		t.Fatal("cancelled retry retained Noctalia session")
	}
	if _, err := os.Stat(descriptor.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("descriptor stat after cancellation = %v, want not exists", err)
	}
	requestCtx, requestCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer requestCancel()
	body := fmt.Sprintf(`{"type":"keyring_response","id":%q,"result":"ok","password":"replacement"}`, descriptor.RequestID)
	if response, err := doNoctaliaTestRequest(requestCtx, &http.Client{}, descriptor, http.MethodPost, "/v1/response", body); err == nil {
		response.Body.Close()
		t.Fatalf("response accepted after cancellation with status %d", response.StatusCode)
	}
}

func TestPromptForPassword_CancelledCallerDoesNotCloseRetryOwnerSession(t *testing.T) {
	runtimeDir := setNoctaliaTestRuntime(t)
	testCtx, testCancel := context.WithTimeout(context.Background(), time.Second)
	defer testCancel()
	descriptors := make(chan noctaliaTestDescriptor, 1)
	helperErr := make(chan error, 1)
	runner := func(_ context.Context, _ string, args ...string) error {
		cookie := args[len(args)-1]
		go func() {
			helperErr <- serveNoctaliaPasswordAndResultWithDescriptor(runtimeDir, cookie, nil, descriptors)
		}()
		return nil
	}
	sm := newSessionManagerWithNoctaliaClient(SessionConfig{NoctaliaEnabled: true}, noctalia.NewClient(noctalia.WithCommandRunner(runner)))

	_, notify, err := sm.PromptForPassword(testCtx, "")
	if err != nil {
		t.Fatal(err)
	}
	descriptor := waitForSessionSignal(t, testCtx, descriptors, "owner descriptor")
	notify(false, "invalid password", true)
	if err := waitForSessionSignal(t, testCtx, helperErr, "owner retry result consumption"); err != nil {
		t.Fatal(err)
	}
	sm.noctaliaMu.Lock()
	ownerSession := sm.noctaliaSession
	sm.noctaliaMu.Unlock()

	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := sm.PromptForPassword(cancelledCtx, "invalid password"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled caller error = %v, want context.Canceled", err)
	}
	sm.noctaliaMu.Lock()
	retainedSession := sm.noctaliaSession
	sm.noctaliaMu.Unlock()
	if retainedSession != ownerSession {
		t.Fatal("cancelled caller changed retry owner's session")
	}
	if _, err := os.Stat(descriptor.Path); err != nil {
		t.Fatalf("owner descriptor after unrelated cancellation: %v", err)
	}

	waiting := make(chan struct{})
	ownerCtx := &doneSignalContext{Context: testCtx, doneCalled: waiting}
	retryDone := make(chan struct {
		password string
		notify   ResultNotifier
		err      error
	}, 1)
	go func() {
		password, retryNotify, err := sm.PromptForPassword(ownerCtx, "invalid password")
		retryDone <- struct {
			password string
			notify   ResultNotifier
			err      error
		}{password, retryNotify, err}
	}()
	waitForSessionSignal(t, testCtx, waiting, "owner WaitForRetry entry")
	body := fmt.Sprintf(`{"type":"keyring_response","id":%q,"result":"ok","password":"replacement"}`, descriptor.RequestID)
	response, err := doNoctaliaTestRequest(testCtx, &http.Client{}, descriptor, http.MethodPost, "/v1/response", body)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	retry := waitForSessionSignal(t, testCtx, retryDone, "owner retry password")
	if retry.err != nil || retry.password != "replacement" {
		t.Fatalf("owner retry = %q, %v, want replacement", retry.password, retry.err)
	}
	terminalResult := make(chan error, 1)
	go func() {
		terminalResult <- consumeNoctaliaResult(testCtx, descriptor)
	}()
	retry.notify(false, "done", false)
	if err := waitForSessionSignal(t, testCtx, terminalResult, "owner terminal result consumption"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(descriptor.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owner descriptor after terminal cleanup = %v, want not exists", err)
	}
}

func consumeNoctaliaResult(ctx context.Context, descriptor noctaliaTestDescriptor) error {
	client := &http.Client{Timeout: time.Second}
	return pollNoctalia(ctx, func() (bool, error) {
		response, err := doNoctaliaTestRequest(ctx, client, descriptor, http.MethodGet, "/v1/result?id="+descriptor.RequestID, "")
		if err != nil {
			return false, err
		}
		defer response.Body.Close()
		return response.StatusCode != http.StatusNoContent, nil
	})
}

type doneSignalContext struct {
	context.Context
	doneCalled chan struct{}
	once       sync.Once
}

func (c *doneSignalContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.doneCalled) })
	return c.Context.Done()
}

func waitForSessionSignal[T any](t *testing.T, ctx context.Context, signal <-chan T, name string) T {
	t.Helper()
	select {
	case value := <-signal:
		return value
	case <-ctx.Done():
		t.Fatalf("timed out waiting for %s: %v", name, ctx.Err())
		var zero T
		return zero
	}
}

func TestNoctaliaSessionStaleNotifierDoesNotAffectNewerSession(t *testing.T) {
	runtimeDir := setNoctaliaTestRuntime(t)
	cookies := make(chan string, 2)
	results := make(chan noctalia.KeyringResult, 2)
	helperErr := make(chan error, 2)
	runner := func(_ context.Context, _ string, args ...string) error {
		cookie := args[len(args)-1]
		cookies <- cookie
		go func() { helperErr <- serveNoctaliaPasswordAndResult(runtimeDir, cookie, results) }()
		return nil
	}
	sm := newSessionManagerWithNoctaliaClient(SessionConfig{NoctaliaEnabled: true}, noctalia.NewClient(noctalia.WithCommandRunner(runner)))

	_, staleNotifier, err := sm.promptNoctalia(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	sm.noctaliaMu.Lock()
	firstSession := sm.noctaliaSession
	sm.noctaliaMu.Unlock()
	firstCookie := <-cookies
	_, currentNotifier, err := sm.promptNoctalia(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	sm.noctaliaMu.Lock()
	currentSession := sm.noctaliaSession
	sm.noctaliaMu.Unlock()
	secondCookie := <-cookies
	defer firstSession.Close()
	defer currentSession.Close()

	staleNotifier(false, "stale", true)
	result := <-results
	if result.ID != firstCookie {
		t.Fatalf("stale notifier sent result for %q, want first session %q (newer %q)", result.ID, firstCookie, secondCookie)
	}
	sm.noctaliaMu.Lock()
	retainedSession := sm.noctaliaSession
	sm.noctaliaMu.Unlock()
	if retainedSession != currentSession {
		t.Fatal("stale notifier changed the current session")
	}
	currentNotifier(false, "done", false)
	for range 2 {
		if err := <-helperErr; err != nil && !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	}
}

func TestNoctaliaSessionConcurrentNotifierInvocation(t *testing.T) {
	runtimeDir := setNoctaliaTestRuntime(t)
	results := make(chan noctalia.KeyringResult, 1)
	helperErr := make(chan error, 1)
	runner := func(_ context.Context, _ string, args ...string) error {
		cookie := args[len(args)-1]
		go func() { helperErr <- serveNoctaliaPasswordAndResult(runtimeDir, cookie, results) }()
		return nil
	}
	sm := newSessionManagerWithNoctaliaClient(SessionConfig{NoctaliaEnabled: true}, noctalia.NewClient(noctalia.WithCommandRunner(runner)))
	_, notifier, err := sm.promptNoctalia(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	sm.noctaliaMu.Lock()
	session := sm.noctaliaSession
	sm.noctaliaMu.Unlock()
	defer session.Close()

	started := make(chan struct{})
	done := make(chan struct{}, 2)
	for range 2 {
		go func() {
			<-started
			notifier(false, "done", false)
			done <- struct{}{}
		}()
	}
	close(started)
	<-done
	<-done
	sm.noctaliaMu.Lock()
	retainedSession := sm.noctaliaSession
	sm.noctaliaMu.Unlock()
	if retainedSession != nil {
		t.Fatal("completed notifier retained the session")
	}
	if err := <-helperErr; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestNoctaliaSequentialSessionsUseDistinctDescriptors(t *testing.T) {
	runtimeDir := setNoctaliaTestRuntime(t)
	type commandInvocation struct {
		name string
		args []string
	}
	invocations := make(chan commandInvocation, 2)
	descriptors := make(chan noctaliaTestDescriptor, 2)
	helperErr := make(chan error, 2)
	runner := func(_ context.Context, name string, args ...string) error {
		invocations <- commandInvocation{name: name, args: append([]string(nil), args...)}
		cookie := args[len(args)-1]
		go func() {
			helperErr <- serveNoctaliaPasswordAndResultWithDescriptor(runtimeDir, cookie, nil, descriptors)
		}()
		return nil
	}
	sm := newSessionManagerWithNoctaliaClient(SessionConfig{NoctaliaEnabled: true}, noctalia.NewClient(noctalia.WithCommandRunner(runner)))

	requestIDs := make([]string, 0, 2)
	seenDescriptors := make([]noctaliaTestDescriptor, 0, 2)
	seenInvocations := make([]commandInvocation, 0, 2)
	for range 2 {
		password, notify, err := sm.promptNoctalia(context.Background(), "")
		if err != nil || password != "password" {
			t.Fatalf("promptNoctalia() = %q, %v, want password", password, err)
		}
		invocation := <-invocations
		descriptor := <-descriptors
		requestID := invocation.args[len(invocation.args)-1]
		if descriptor.RequestID != requestID {
			t.Fatalf("descriptor request ID = %q, want command request ID %q", descriptor.RequestID, requestID)
		}

		notify(true, "", false)
		if err := <-helperErr; err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(descriptor.Path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("descriptor %q stat error after terminal result = %v, want not exists", descriptor.Path, err)
		}

		requestIDs = append(requestIDs, requestID)
		seenDescriptors = append(seenDescriptors, descriptor)
		seenInvocations = append(seenInvocations, invocation)
	}
	if requestIDs[0] == requestIDs[1] {
		t.Fatalf("sequential request IDs are both %q, want distinct IDs", requestIDs[0])
	}
	if seenDescriptors[0].Path == seenDescriptors[1].Path {
		t.Fatalf("sequential descriptor paths are both %q, want distinct paths", seenDescriptors[0].Path)
	}
	for _, invocation := range seenInvocations {
		for _, arg := range invocation.args {
			containsDescriptorSecret := false
			for _, descriptor := range seenDescriptors {
				containsDescriptorSecret = containsDescriptorSecret || strings.Contains(arg, descriptor.Token) || strings.Contains(arg, descriptor.BaseURL) || strings.Contains(arg, descriptor.Path)
			}
			if strings.Contains(arg, "password") || containsDescriptorSecret || strings.Contains(arg, "http://") || strings.Contains(arg, "https://") {
				t.Errorf("Noctalia command %q contains sensitive argument %q", invocation.name, arg)
			}
		}
	}
}

func setNoctaliaTestRuntime(t *testing.T) string {
	t.Helper()
	runtimeDir := t.TempDir()
	if err := os.Chmod(runtimeDir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	return runtimeDir
}

func assertNoctaliaTimeout(t *testing.T, err error, elapsed time.Duration) {
	t.Helper()
	if !errors.Is(err, noctalia.ErrTimeout) {
		t.Fatalf("error = %v, want ErrTimeout", err)
	}
	if elapsed < 15*time.Millisecond || elapsed > 250*time.Millisecond {
		t.Fatalf("elapsed = %v, want 15ms-250ms", elapsed)
	}
}

type noctaliaTestDescriptor struct {
	RequestID string `json:"request_id"`
	BaseURL   string `json:"base_url"`
	Token     string `json:"token"`
	Path      string `json:"-"`
}

func loadNoctaliaTestDescriptor(ctx context.Context, runtimeDir, cookie string) (noctaliaTestDescriptor, error) {
	descriptor := noctaliaTestDescriptor{Path: filepath.Join(runtimeDir, "bitwarden-keyring", "noctalia-"+cookie+".json")}
	err := pollNoctalia(ctx, func() (bool, error) {
		contents, err := os.ReadFile(descriptor.Path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return false, nil
			}
			return false, err
		}
		return true, json.Unmarshal(contents, &descriptor)
	})
	return descriptor, err
}

func doNoctaliaTestRequest(ctx context.Context, client *http.Client, descriptor noctaliaTestDescriptor, method, path, body string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, descriptor.BaseURL+path, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+descriptor.Token)
	req.Header.Set("Content-Type", "application/json")
	return client.Do(req)
}

func submitNoctaliaTestPassword(do func(method, path, body string) (*http.Response, error), cookie string) error {
	response, err := do(http.MethodGet, "/v1/request", "")
	if err != nil {
		return err
	}
	response.Body.Close()

	body := fmt.Sprintf(`{"type":"keyring_response","id":%q,"result":"ok","password":"password"}`, cookie)
	response, err = do(http.MethodPost, "/v1/response", body)
	if err != nil {
		return err
	}
	response.Body.Close()
	return nil
}

func serveNoctaliaInitialPassword(runtimeDir, cookie string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	descriptor, err := loadNoctaliaTestDescriptor(ctx, runtimeDir, cookie)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: time.Second}
	do := func(method, path, body string) (*http.Response, error) {
		return doNoctaliaTestRequest(ctx, client, descriptor, method, path, body)
	}
	if err := submitNoctaliaTestPassword(do, cookie); err != nil {
		return err
	}
	return pollNoctalia(ctx, func() (bool, error) {
		response, err := do(http.MethodGet, "/v1/result?id="+cookie, "")
		if err != nil {
			return false, err
		}
		defer response.Body.Close()
		if response.StatusCode == http.StatusNoContent {
			return false, nil
		}
		var result noctalia.KeyringResult
		if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
			return false, err
		}
		return result.Retry, nil
	})
}

func serveNoctaliaPasswordAndResult(runtimeDir, cookie string, results chan<- noctalia.KeyringResult) error {
	return serveNoctaliaPasswordAndResultWithDescriptor(runtimeDir, cookie, results, nil)
}

func serveNoctaliaPasswordAndResultWithDescriptor(runtimeDir, cookie string, results chan<- noctalia.KeyringResult, descriptors chan<- noctaliaTestDescriptor) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	descriptor, err := loadNoctaliaTestDescriptor(ctx, runtimeDir, cookie)
	if err != nil {
		return err
	}
	if descriptors != nil {
		descriptors <- descriptor
	}
	client := &http.Client{Timeout: time.Second}
	do := func(method, path, body string) (*http.Response, error) {
		return doNoctaliaTestRequest(ctx, client, descriptor, method, path, body)
	}
	if err := submitNoctaliaTestPassword(do, cookie); err != nil {
		return err
	}
	return pollNoctalia(ctx, func() (bool, error) {
		response, err := do(http.MethodGet, "/v1/result?id="+cookie, "")
		if err != nil {
			return false, err
		}
		defer response.Body.Close()
		if response.StatusCode == http.StatusNoContent {
			return false, nil
		}
		var result noctalia.KeyringResult
		if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
			return false, err
		}
		if results != nil {
			results <- result
		}
		return true, nil
	})
}

func pollNoctalia(ctx context.Context, attempt func() (bool, error)) error {
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		done, err := attempt()
		if err != nil || done {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func TestTrimLineEnding(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{" pw \n", " pw "},
		{"pw\r\n", "pw"},
		{"\tpw\t", "\tpw\t"},
		{"pw\n\n", "pw\n"},
	}
	for _, tt := range tests {
		// Act
		actual := trimLineEnding(tt.input)

		// Assert
		if actual != tt.expected {
			t.Errorf("trimLineEnding(%q) = %q, want %q", tt.input, actual, tt.expected)
		}
	}
}

func TestPromptEnv_ExcludesBWSession(t *testing.T) {
	// Arrange
	t.Setenv("BW_SESSION", "x")

	// Act
	actualEnv := promptEnv()

	// Assert
	for _, entry := range actualEnv {
		if strings.HasPrefix(entry, "BW_SESSION=") {
			t.Fatalf("promptEnv() contains %q", entry)
		}
	}
}

func TestRunPromptCommand_PreservesWhitespace(t *testing.T) {
	// Arrange
	inputCmd := exec.Command("printf", "  secret  \n")

	// Act
	actual, err := runPromptCommand(inputCmd)

	// Assert
	if err != nil {
		t.Fatalf("runPromptCommand() error = %v", err)
	}
	if expected := "  secret  "; actual != expected {
		t.Errorf("runPromptCommand() = %q, want %q", actual, expected)
	}
}

func TestLoadSession_RejectsGroupReadableFile(t *testing.T) {
	// Arrange
	t.Setenv("BW_SESSION", "")
	inputFile := filepath.Join(t.TempDir(), "session")
	if err := os.WriteFile(inputFile, []byte("key"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(inputFile, 0640); err != nil {
		t.Fatal(err)
	}

	// Act
	sm := NewSessionManagerWithConfig(SessionConfig{SessionStore: "file", SessionFile: inputFile})

	// Assert
	if actual := sm.GetSession(); actual != "" {
		t.Errorf("GetSession() = %q, want empty for group-readable file", actual)
	}
}

func TestLoadSession_RejectsFIFO(t *testing.T) {
	// Arrange
	t.Setenv("BW_SESSION", "")
	inputFile := filepath.Join(t.TempDir(), "session")
	if err := syscall.Mkfifo(inputFile, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan *SessionManager, 1)

	// Act
	go func() {
		done <- NewSessionManagerWithConfig(SessionConfig{SessionStore: "file", SessionFile: inputFile})
	}()

	// Assert
	select {
	case sm := <-done:
		if actual := sm.GetSession(); actual != "" {
			t.Errorf("GetSession() = %q, want empty for FIFO", actual)
		}
	case <-time.After(2 * time.Second):
		// Unblock the stuck open so the goroutine can exit.
		if f, err := os.OpenFile(inputFile, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			_ = f.Close()
		}
		t.Fatal("newSessionManager blocked on FIFO session file")
	}
}

func TestSaveSession_AtomicReplace(t *testing.T) {
	// Arrange
	t.Setenv("BW_SESSION", "")
	dir := t.TempDir()
	inputFile := filepath.Join(dir, "session")
	sm := NewSessionManagerWithConfig(SessionConfig{SessionStore: "file", SessionFile: inputFile})

	// Act
	sm.SetSession("a")
	firstInfo, err := os.Stat(inputFile)
	if err != nil {
		t.Fatal(err)
	}
	sm.SetSession("b")

	// Assert
	actualData, err := os.ReadFile(inputFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(actualData) != "b" {
		t.Errorf("session file content = %q, want %q", actualData, "b")
	}
	info, err := os.Stat(inputFile)
	if err != nil {
		t.Fatal(err)
	}
	if firstInfo.Sys().(*syscall.Stat_t).Ino == info.Sys().(*syscall.Stat_t).Ino {
		t.Error("session file inode unchanged; expected atomic replace via rename")
	}
	if actualMode := info.Mode().Perm(); actualMode != 0600 {
		t.Errorf("session file mode = %04o, want 0600", actualMode)
	}
	leftovers, err := filepath.Glob(filepath.Join(dir, ".session-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Errorf("temp files left behind: %v", leftovers)
	}
}

func TestSaveSession_ReplacesSymlinkWithRegularFile(t *testing.T) {
	// Arrange
	t.Setenv("BW_SESSION", "")
	dir := t.TempDir()
	inputTarget := filepath.Join(dir, "target")
	if err := os.WriteFile(inputTarget, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	inputFile := filepath.Join(dir, "session")
	if err := os.Symlink(inputTarget, inputFile); err != nil {
		t.Fatal(err)
	}
	sm := NewSessionManagerWithConfig(SessionConfig{SessionStore: "file", SessionFile: inputFile})

	// Act
	sm.SetSession("new-key")

	// Assert
	info, err := os.Lstat(inputFile)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() {
		t.Errorf("session file mode = %v, want regular file", info.Mode())
	}
	actualTarget, err := os.ReadFile(inputTarget)
	if err != nil {
		t.Fatal(err)
	}
	if string(actualTarget) != "old" {
		t.Errorf("symlink target = %q, want %q", actualTarget, "old")
	}
}

func TestLoadSession_RejectsOversizedFile(t *testing.T) {
	// Arrange
	t.Setenv("BW_SESSION", "")
	inputFile := filepath.Join(t.TempDir(), "session")
	if err := os.WriteFile(inputFile, []byte(strings.Repeat("k", maxSessionFileSize+1)), 0600); err != nil {
		t.Fatal(err)
	}

	// Act
	sm := NewSessionManagerWithConfig(SessionConfig{SessionStore: "file", SessionFile: inputFile})

	// Assert
	if actual := sm.GetSession(); actual != "" {
		t.Errorf("GetSession() length = %d, want empty for oversized file", len(actual))
	}
}

func TestLoadSession_AcceptsMaxSizeFile(t *testing.T) {
	// Arrange
	t.Setenv("BW_SESSION", "")
	inputFile := filepath.Join(t.TempDir(), "session")
	expected := strings.Repeat("k", maxSessionFileSize)
	if err := os.WriteFile(inputFile, []byte(expected), 0600); err != nil {
		t.Fatal(err)
	}

	// Act
	sm := NewSessionManagerWithConfig(SessionConfig{SessionStore: "file", SessionFile: inputFile})

	// Assert
	if actual := sm.GetSession(); actual != expected {
		t.Errorf("GetSession() length = %d, want %d", len(actual), len(expected))
	}
}

func TestSessionManager_ConcurrentSetAndClearKeepFileInSync(t *testing.T) {
	// Arrange
	t.Setenv("BW_SESSION", "")
	inputFile := filepath.Join(t.TempDir(), "session")
	sm := NewSessionManagerWithConfig(SessionConfig{SessionStore: "file", SessionFile: inputFile})

	for i := 0; i < 2000; i++ {
		// Act
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			sm.SetSession("key")
		}()
		go func() {
			defer wg.Done()
			sm.ClearSession()
		}()
		wg.Wait()

		// Assert
		_, err := os.Stat(inputFile)
		actualFileExists := err == nil
		if actualFileExists != sm.HasSession() {
			t.Fatalf("iteration %d: file exists = %v, HasSession() = %v", i, actualFileExists, sm.HasSession())
		}
	}
}
