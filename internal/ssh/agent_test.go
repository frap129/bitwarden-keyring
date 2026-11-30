package ssh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh/agent"

	"github.com/joe/bitwarden-keyring/internal/bitwarden"
)

// privateTempDir returns a 0700 temp dir; t.TempDir() subdirs follow the umask (often 0775).
func privateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatalf("Chmod() error = %v", err)
	}
	return dir
}

func TestServer_SocketPath(t *testing.T) {
	socketPath := "/tmp/test-ssh-agent.sock"
	server := NewServer(socketPath, nil)

	if server.SocketPath() != socketPath {
		t.Errorf("SocketPath() = %v, want %v", server.SocketPath(), socketPath)
	}
}

func TestServer_StartStop(t *testing.T) {
	// Use a temporary directory for the socket
	tmpDir := privateTempDir(t)
	socketPath := filepath.Join(tmpDir, "ssh.sock")

	// Create a mock client - we won't actually use it for this test
	client := bitwarden.NewClient(8087)

	server := NewServer(socketPath, client)
	server.SetDebug(true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Start the server
	if err := server.Start(ctx); err != nil {
		t.Fatalf("Start() error = %v", err)
	}

	// Verify socket exists
	if _, err := os.Stat(socketPath); os.IsNotExist(err) {
		t.Error("Socket file should exist after Start()")
	}

	// Verify we can connect
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Errorf("Failed to connect to socket: %v", err)
	} else {
		conn.Close()
	}

	// Stop the server
	if err := server.Stop(); err != nil {
		t.Errorf("Stop() error = %v", err)
	}

	// Give it a moment to clean up
	time.Sleep(100 * time.Millisecond)

	// Verify socket is removed
	if _, err := os.Stat(socketPath); !os.IsNotExist(err) {
		t.Error("Socket file should be removed after Stop()")
	}
}

func TestServer_StaleSocketRemoval(t *testing.T) {
	tmpDir := privateTempDir(t)
	socketPath := filepath.Join(tmpDir, "ssh.sock")

	// Create a server, start it, then stop it without removing the socket manually
	// This simulates a stale socket from a previous run
	client := bitwarden.NewClient(8087)
	server1 := NewServer(socketPath, client)

	ctx, cancel := context.WithCancel(context.Background())

	if err := server1.Start(ctx); err != nil {
		t.Fatalf("First Start() error = %v", err)
	}

	// Stop the server (which removes the socket)
	cancel()
	server1.Stop()

	// Manually recreate a stale socket by creating a new listener and immediately closing it
	// But leave the file behind by using the lower-level syscall
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("Failed to create socket: %v", err)
	}

	// Get the socket file to verify it exists before closing
	_, err = os.Stat(socketPath)
	if err != nil {
		listener.Close()
		t.Fatalf("Socket should exist while listener is open: %v", err)
	}

	// Close the listener - on some systems this removes the socket file
	listener.Close()

	// If the socket file was removed, skip this test
	if _, err := os.Stat(socketPath); os.IsNotExist(err) {
		t.Skip("Socket file was removed when listener closed - cannot test stale socket removal")
	}

	// Now try to start a new server - it should remove the stale socket
	server2 := NewServer(socketPath, client)
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()

	if err := server2.Start(ctx2); err != nil {
		t.Fatalf("Start() should remove stale socket, error = %v", err)
	}

	server2.Stop()
}

func TestServer_NotSocketError(t *testing.T) {
	tmpDir := privateTempDir(t)
	socketPath := filepath.Join(tmpDir, "ssh.sock")

	// Create a regular file (not a socket)
	f, err := os.Create(socketPath)
	if err != nil {
		t.Fatalf("Failed to create file: %v", err)
	}
	f.Close()

	client := bitwarden.NewClient(8087)
	server := NewServer(socketPath, client)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Start should fail with ErrNotSocket
	err = server.Start(ctx)
	if err == nil {
		server.Stop()
		t.Fatal("Start() should fail when path is a regular file, not a socket")
	}

	// Verify it's the correct error
	if !errors.Is(err, ErrNotSocket) {
		t.Errorf("Expected ErrNotSocket, got: %v", err)
	}
}

func TestServer_SocketInUse(t *testing.T) {
	tmpDir := privateTempDir(t)
	socketPath := filepath.Join(tmpDir, "ssh.sock")

	client := bitwarden.NewClient(8087)

	// Start first server
	server1 := NewServer(socketPath, client)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := server1.Start(ctx); err != nil {
		t.Fatalf("First Start() error = %v", err)
	}
	defer server1.Stop()

	// Try to start second server on same socket
	server2 := NewServer(socketPath, client)
	err := server2.Start(ctx)
	if err == nil {
		server2.Stop()
		t.Error("Second Start() should fail when socket is in use")
	}
}

func TestDefaultSocketPath(t *testing.T) {
	// Test with XDG_RUNTIME_DIR set
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")
	path := DefaultSocketPath()
	expected := "/run/user/1000/bitwarden-keyring/ssh.sock"
	if path != expected {
		t.Errorf("DefaultSocketPath() with XDG_RUNTIME_DIR = %v, want %v", path, expected)
	}

	// Test without XDG_RUNTIME_DIR
	t.Setenv("XDG_RUNTIME_DIR", "")
	path = DefaultSocketPath()
	uid := os.Geteuid()
	expected = filepath.Join(os.TempDir(), fmt.Sprintf("bitwarden-keyring-%d", uid), "ssh.sock")
	if path != expected {
		t.Errorf("DefaultSocketPath() without XDG_RUNTIME_DIR = %v, want %v", path, expected)
	}
}

func TestDefaultSocketPath_TmpFallback_UsesSubdirectory(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "")
	path := DefaultSocketPath()
	// Should be like /tmp/bitwarden-keyring-<uid>/ssh.sock
	uid := os.Geteuid()
	expected := filepath.Join(os.TempDir(), fmt.Sprintf("bitwarden-keyring-%d", uid), "ssh.sock")
	if path != expected {
		t.Errorf("got %q, want %q", path, expected)
	}
}

func TestServer_Start_RejectsSymlinkedSocketDir(t *testing.T) {
	// Create a temp directory for our test
	tmpDir := t.TempDir()

	// Create a "real" directory
	realDir := filepath.Join(tmpDir, "real")
	if err := os.MkdirAll(realDir, 0700); err != nil {
		t.Fatalf("Failed to create real directory: %v", err)
	}

	// Create a symlink pointing to the real directory
	symlinkDir := filepath.Join(tmpDir, "symlink")
	if err := os.Symlink(realDir, symlinkDir); err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}

	socketPath := filepath.Join(symlinkDir, "ssh.sock")
	client := bitwarden.NewClient(8087)
	server := NewServer(socketPath, client)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	err := server.Start(ctx)
	if err == nil {
		server.Stop()
		t.Fatal("Start() should reject symlinked socket directory")
	}

	if !errors.Is(err, ErrInsecureSocketDir) {
		t.Errorf("Expected ErrInsecureSocketDir, got: %v", err)
	}
}

func TestServer_Start_RejectsWrongOwnerSocketDir(t *testing.T) {
	// This test requires creating a directory owned by a different user.
	// In most test environments, this is not possible without root privileges.
	// We skip this test since we cannot reliably create a directory with
	// a different owner in a standard unit test environment.
	t.Skip("Skipping test - cannot reliably create directory with different owner in unit test")
}

func TestServer_Start_RejectsExistingWorldWritableDir(t *testing.T) {
	// Arrange
	inputDir := filepath.Join(t.TempDir(), "world-writable")
	if err := os.Mkdir(inputDir, 0700); err != nil {
		t.Fatalf("Mkdir() error = %v", err)
	}
	if err := os.Chmod(inputDir, 0777); err != nil {
		t.Fatalf("Chmod() error = %v", err)
	}
	server := NewServer(filepath.Join(inputDir, "ssh.sock"), nil)

	// Act
	actualErr := server.Start(context.Background())

	// Assert
	if actualErr == nil {
		server.Stop()
	}
	if !errors.Is(actualErr, ErrInsecureSocketDir) {
		t.Errorf("Start() error = %v, want ErrInsecureSocketDir", actualErr)
	}
	fi, err := os.Stat(inputDir)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if actualPerm := fi.Mode().Perm(); actualPerm != 0777 {
		t.Errorf("dir perm = %04o, want 0777 (unchanged)", actualPerm)
	}
}

func TestServer_Start_CreatesDir0700(t *testing.T) {
	// Arrange
	inputDir := filepath.Join(t.TempDir(), "missing")
	server := NewServer(filepath.Join(inputDir, "ssh.sock"), nil)

	// Act
	err := server.Start(context.Background())

	// Assert
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	defer server.Stop()
	fi, err := os.Stat(inputDir)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if actualPerm := fi.Mode().Perm(); actualPerm != 0700 {
		t.Errorf("dir perm = %04o, want 0700", actualPerm)
	}
}

func stopWithin(t *testing.T, server *Server, timeout time.Duration) {
	t.Helper()
	stopped := make(chan struct{})
	go func() {
		server.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(timeout):
		t.Fatalf("Stop() did not return within %v", timeout)
	}
}

func TestServer_StopWithOpenConnection(t *testing.T) {
	// Arrange
	socketPath := filepath.Join(privateTempDir(t), "ssh.sock")
	server := NewServer(socketPath, nil)
	if err := server.Start(context.Background()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	defer conn.Close()

	// Act / Assert
	stopWithin(t, server, 2*time.Second)
}

type blockingListClient struct {
	mockBitwardenClient
	listStarted chan struct{}
	once        sync.Once
}

func (c *blockingListClient) ListItems(ctx context.Context) ([]bitwarden.Item, error) {
	c.once.Do(func() { close(c.listStarted) })
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestServer_StopWhileKeyringBlocked(t *testing.T) {
	// Arrange
	socketPath := filepath.Join(privateTempDir(t), "ssh.sock")
	mockClient := &blockingListClient{listStarted: make(chan struct{})}
	server := NewServer(socketPath, nil)
	server.keyring = NewKeyring(mockClient)
	if err := server.Start(context.Background()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	defer conn.Close()
	go agent.NewClient(conn).List()
	select {
	case <-mockClient.listStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("ListItems was not called")
	}

	// Act / Assert
	stopWithin(t, server, 2*time.Second)
}

type fakeListener struct {
	mu        sync.Mutex
	calls     []time.Time
	failures  int
	closedErr error
}

func (l *fakeListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, time.Now())
	if len(l.calls) <= l.failures {
		return nil, errors.New("temporary accept failure")
	}
	return nil, l.closedErr
}

func (l *fakeListener) Close() error   { return nil }
func (l *fakeListener) Addr() net.Addr { return &net.UnixAddr{Name: "fake", Net: "unix"} }

func TestAcceptLoop_BackoffAndClosed(t *testing.T) {
	// Arrange
	mockListener := &fakeListener{failures: 3, closedErr: fmt.Errorf("accept: %w", net.ErrClosed)}
	server := NewServer("", nil)
	server.done = make(chan struct{})
	server.conns = make(map[net.Conn]struct{})
	server.wg.Add(1)
	returned := make(chan struct{})

	// Act
	go func() {
		server.acceptLoop(context.Background(), mockListener)
		close(returned)
	}()

	// Assert
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		close(server.done)
		t.Fatal("acceptLoop did not return after net.ErrClosed")
	}
	mockListener.mu.Lock()
	defer mockListener.mu.Unlock()
	actualCalls := mockListener.calls
	if len(actualCalls) != 4 {
		t.Fatalf("Accept calls = %d, want 4", len(actualCalls))
	}
	if gap := actualCalls[1].Sub(actualCalls[0]); gap < 5*time.Millisecond {
		t.Errorf("gap(1->2) = %v, want >= 5ms", gap)
	}
	if gap := actualCalls[2].Sub(actualCalls[1]); gap < 10*time.Millisecond {
		t.Errorf("gap(2->3) = %v, want >= 10ms", gap)
	}
}

func TestNewServer_PurgesKeyringWhenClientObservesLock(t *testing.T) {
	// Arrange
	mockServe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"success":true,"data":{"template":{"status":"locked"}}}`)
	}))
	defer mockServe.Close()
	serveURL, err := url.Parse(mockServe.URL)
	if err != nil {
		t.Fatalf("url.Parse() error = %v", err)
	}
	port, err := strconv.Atoi(serveURL.Port())
	if err != nil {
		t.Fatalf("Atoi() error = %v", err)
	}
	client := bitwarden.NewClient(port)
	client.SetAutoUnlock(false)
	server := NewServer(filepath.Join(t.TempDir(), "ssh.sock"), client)
	inputItem, _ := newED25519KeyItem(t, "key1")
	inputSigner, err := ParseSSHKey(&inputItem)
	if err != nil {
		t.Fatalf("ParseSSHKey() error = %v", err)
	}
	server.keyring.mu.Lock()
	server.keyring.keys = []*SSHKeyItem{{ID: inputItem.ID, Name: inputItem.Name, Signer: inputSigner}}
	server.keyring.loadedAt = time.Now()
	server.keyring.mu.Unlock()

	// Act
	locked, err := client.IsLocked(context.Background())

	// Assert
	if err != nil || !locked {
		t.Fatalf("IsLocked() = %v, %v; want true, nil", locked, err)
	}
	server.keyring.mu.RLock()
	defer server.keyring.mu.RUnlock()
	if len(server.keyring.keys) != 0 || !server.keyring.loadedAt.IsZero() {
		t.Errorf("keyring cache not purged: keys = %d, loadedAt = %v", len(server.keyring.keys), server.keyring.loadedAt)
	}
}
