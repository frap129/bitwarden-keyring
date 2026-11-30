package dbus

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/joe/bitwarden-keyring/internal/bitwarden"
)

// fakeVault is an in-memory stand-in for the `bw serve` REST API.
type fakeVault struct {
	mu             sync.Mutex
	items          map[string]bitwarden.Item
	locked         bool
	unlockPassword string
	nextID         int
	getCalls       int
	updateCalls    int
	unlockCalls    int
	listCalls      int
	listURLs       []string // `url` query param of each list call
	listHook       func()   // if set, runs after each list snapshot is taken and before it is served, without fv.mu held
}

func newFakeVault(t *testing.T, items ...bitwarden.Item) (*fakeVault, *bitwarden.Client) {
	t.Helper()

	fv := &fakeVault{
		items:          make(map[string]bitwarden.Item),
		unlockPassword: "correct",
	}
	for _, item := range items {
		fv.items[item.ID] = item
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", fv.handleStatus)
	mux.HandleFunc("GET /list/object/items", fv.handleList)
	mux.HandleFunc("GET /object/item/{id}", fv.handleGet)
	mux.HandleFunc("PUT /object/item/{id}", fv.handleUpdate)
	mux.HandleFunc("DELETE /object/item/{id}", fv.handleDelete)
	mux.HandleFunc("POST /object/item", fv.handleCreate)
	mux.HandleFunc("POST /unlock", fv.handleUnlock)
	mux.HandleFunc("POST /lock", fv.handleLock)

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	serverURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("parse fake vault URL: %v", err)
	}
	port, err := strconv.Atoi(serverURL.Port())
	if err != nil {
		t.Fatalf("parse fake vault port: %v", err)
	}

	client := bitwarden.NewClientWithConfig(port, bitwarden.SessionConfig{SessionStore: "memory"})
	client.SetAutoUnlock(false)
	return fv, client
}

func writeFakeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeFakeData(w http.ResponseWriter, data any) {
	writeFakeJSON(w, http.StatusOK, map[string]any{"success": true, "data": data})
}

func writeFakeError(w http.ResponseWriter, status int, message string) {
	writeFakeJSON(w, status, map[string]any{"success": false, "message": message})
}

func writeFakeLocked(w http.ResponseWriter) {
	writeFakeError(w, http.StatusBadRequest, "Vault is locked.")
}

func (fv *fakeVault) handleStatus(w http.ResponseWriter, _ *http.Request) {
	fv.mu.Lock()
	status := "unlocked"
	if fv.locked {
		status = "locked"
	}
	fv.mu.Unlock()
	writeFakeData(w, map[string]any{"template": map[string]any{"status": status}})
}

func (fv *fakeVault) handleList(w http.ResponseWriter, r *http.Request) {
	fv.mu.Lock()
	fv.listCalls++
	fv.listURLs = append(fv.listURLs, r.URL.Query().Get("url"))
	locked, hook := fv.locked, fv.listHook
	items := make([]bitwarden.Item, 0, len(fv.items))
	for _, item := range fv.items {
		items = append(items, item)
	}
	fv.mu.Unlock()
	if hook != nil {
		hook()
	}
	if locked {
		writeFakeLocked(w)
		return
	}
	slices.SortFunc(items, func(a, b bitwarden.Item) int { return cmp.Compare(a.ID, b.ID) })
	writeFakeData(w, map[string]any{"data": items})
}

func (fv *fakeVault) handleGet(w http.ResponseWriter, r *http.Request) {
	fv.mu.Lock()
	defer fv.mu.Unlock()
	fv.getCalls++
	if fv.locked {
		writeFakeLocked(w)
		return
	}
	item, ok := fv.items[r.PathValue("id")]
	if !ok {
		writeFakeError(w, http.StatusNotFound, "Not found.")
		return
	}
	writeFakeData(w, item)
}

func (fv *fakeVault) handleUpdate(w http.ResponseWriter, r *http.Request) {
	fv.mu.Lock()
	defer fv.mu.Unlock()
	fv.updateCalls++
	if fv.locked {
		writeFakeLocked(w)
		return
	}
	id := r.PathValue("id")
	existing, ok := fv.items[id]
	if !ok {
		writeFakeError(w, http.StatusNotFound, "Not found.")
		return
	}
	var updated bitwarden.Item
	if err := json.NewDecoder(r.Body).Decode(&updated); err != nil {
		writeFakeError(w, http.StatusBadRequest, "Invalid request.")
		return
	}
	updated.ID = id
	updated.CreationDate = existing.CreationDate
	updated.RevisionDate = time.Now().UTC()
	fv.items[id] = updated
	writeFakeData(w, updated)
}

func (fv *fakeVault) handleDelete(w http.ResponseWriter, r *http.Request) {
	fv.mu.Lock()
	defer fv.mu.Unlock()
	if fv.locked {
		writeFakeLocked(w)
		return
	}
	id := r.PathValue("id")
	if _, ok := fv.items[id]; !ok {
		writeFakeError(w, http.StatusNotFound, "Not found.")
		return
	}
	delete(fv.items, id)
	writeFakeJSON(w, http.StatusOK, map[string]any{"success": true})
}

func (fv *fakeVault) handleCreate(w http.ResponseWriter, r *http.Request) {
	fv.mu.Lock()
	defer fv.mu.Unlock()
	if fv.locked {
		writeFakeLocked(w)
		return
	}
	var created bitwarden.Item
	if err := json.NewDecoder(r.Body).Decode(&created); err != nil {
		writeFakeError(w, http.StatusBadRequest, "Invalid request.")
		return
	}
	fv.nextID++
	created.ID = fmt.Sprintf("00000000-0000-0000-0000-%012d", fv.nextID)
	now := time.Now().UTC()
	created.CreationDate = now
	created.RevisionDate = now
	fv.items[created.ID] = created
	writeFakeData(w, created)
}

func (fv *fakeVault) handleUnlock(w http.ResponseWriter, r *http.Request) {
	fv.mu.Lock()
	defer fv.mu.Unlock()
	fv.unlockCalls++
	var req bitwarden.UnlockRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Password != fv.unlockPassword {
		writeFakeError(w, http.StatusBadRequest, "Invalid master password")
		return
	}
	fv.locked = false
	writeFakeData(w, map[string]any{"title": "Your vault is now unlocked!", "raw": "fake-session-key"})
}

func (fv *fakeVault) handleLock(w http.ResponseWriter, _ *http.Request) {
	fv.mu.Lock()
	fv.locked = true
	fv.mu.Unlock()
	writeFakeData(w, map[string]any{"title": "Your vault is locked."})
}

// fakeZenity replaces PATH with a directory holding only a zenity shell script.
func fakeZenity(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "zenity")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatalf("write fake zenity: %v", err)
	}
	t.Setenv("PATH", dir)
}

// newTestService builds a Service without a D-Bus connection.
func newTestService(t *testing.T, bw *bitwarden.Client) *Service {
	t.Helper()

	sessionManager := NewSessionManager(nil)
	sessionManager.exportFunc = func(*Session) error { return nil }
	sessionManager.unexportFunc = func(*dbus.Conn, dbus.ObjectPath, string, bool) {}

	itemManager := NewItemManager(nil, bw, sessionManager)
	itemManager.exportFunc = func(*Item) error { return nil }

	collectionManager := NewCollectionManager(nil, bw, itemManager, sessionManager)
	collectionManager.exportFunc = func(*Collection) error { return nil }

	promptManager := NewPromptManager(nil, bw)
	promptManager.exportFunc = func(*Prompt) error { return nil }

	s := &Service{
		bwClient:          bw,
		sessionManager:    sessionManager,
		collectionManager: collectionManager,
		itemManager:       itemManager,
		promptManager:     promptManager,
	}
	if _, err := collectionManager.EnsureDefaultCollection(); err != nil {
		t.Fatalf("EnsureDefaultCollection: %v", err)
	}
	s.registerLockListener()
	return s
}

type emittedSignal struct {
	Path dbus.ObjectPath
	Name string
	Args []any
}

type emitRecorder struct {
	mu      sync.Mutex
	signals []emittedSignal
}

// recordEmits captures emitted signals; callers must not use t.Parallel.
func recordEmits(t *testing.T) *emitRecorder {
	t.Helper()
	rec := &emitRecorder{}
	observer := func(path dbus.ObjectPath, signalName string, args ...any) {
		rec.mu.Lock()
		rec.signals = append(rec.signals, emittedSignal{Path: path, Name: signalName, Args: args})
		rec.mu.Unlock()
	}
	emitObserver.Store(&observer)
	t.Cleanup(func() { emitObserver.Store(nil) })
	return rec
}

func (r *emitRecorder) Has(path dbus.ObjectPath, name string) bool {
	return len(r.Find(path, name)) > 0
}

// Find returns the args of every recorded signal matching path and name.
func (r *emitRecorder) Find(path dbus.ObjectPath, name string) [][]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	var found [][]any
	for _, s := range r.signals {
		if s.Path == path && s.Name == name {
			found = append(found, s.Args)
		}
	}
	return found
}
