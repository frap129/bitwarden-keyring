package bitwarden

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// jsonBody marshals v to JSON and returns a reader for HTTP request bodies.
// This is a convenience helper to avoid repeated json.Marshal + bytes.NewReader patterns.
func jsonBody(v interface{}) (io.Reader, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return bytes.NewReader(data), nil
}

// decodeJSON reads JSON from r into v with a descriptive error message.
func decodeJSON(r io.Reader, v interface{}, what string) error {
	if err := json.NewDecoder(r).Decode(v); err != nil {
		return fmt.Errorf("failed to decode %s: %w", what, err)
	}
	return nil
}

// APIError represents a sanitized API error that never leaks HTTP response bodies.
type APIError struct {
	StatusCode int
	Path       string
	debugBody  string
}

// Error returns a safe error message without leaking the HTTP response body.
func (e *APIError) Error() string {
	return fmt.Sprintf("API error %d on %s", e.StatusCode, e.Path)
}

// DebugDetails returns body-free diagnostic details.
func (e *APIError) DebugDetails() string {
	return e.debugBody
}

// ErrInvalidPassword indicates the master password was incorrect
var ErrInvalidPassword = errors.New("invalid master password")

// ErrMaxRetriesExceeded indicates the maximum password retry attempts were exceeded
var ErrMaxRetriesExceeded = errors.New("maximum password attempts exceeded")

var errUnlockFlightAborted = errors.New("unlock attempt aborted")

// maxErrorBody is the maximum number of bytes to read from error response bodies
// for debug logging. When exceeded, the body is truncated with an indicator.
const maxErrorBody = 4096

// ResultNotifier is a callback to notify the prompter of the unlock result.
// For prompters that support two-phase communication (like Noctalia), this allows
// showing inline retry feedback without re-opening the prompt.
type ResultNotifier func(success bool, errMsg string, allowRetry bool)

type unlockFlight struct {
	done chan struct{}
	err  error
}

// passwordPrompter provides a way to prompt for passwords.
// It is implemented by SessionManager and can be overridden in tests.
type passwordPrompter interface {
	// PromptForPassword prompts the user for their master password.
	// If errMsg is non-empty, it should be displayed as part of the prompt (for retry feedback).
	// Returns the password and an optional ResultNotifier.
	// The ResultNotifier should be called after the unlock attempt to inform the prompter of the result.
	// If the notifier is nil, the prompter doesn't support result notifications.
	PromptForPassword(ctx context.Context, errMsg string) (password string, notifier ResultNotifier, err error)
}

// serveStart carries the readiness result of one serve process.
// err is written before done is closed.
type serveStart struct {
	done chan struct{}
	err  error
}

// Client provides access to the Bitwarden CLI REST API
type Client struct {
	baseURL          string
	httpClient       *http.Client
	session          *SessionManager
	mu               sync.RWMutex
	serveCmd         *exec.Cmd
	serveExited      chan struct{} // closed when Wait() returns
	serveStart       *serveStart   // readiness of the current serve process
	serveErr         error         // last exit error
	servePID         int           // process ID
	unlockFlightMu   sync.Mutex
	unlockFlight     *unlockFlight
	flightWaiterHook func(*unlockFlight)
	autoUnlock       atomic.Bool
	debug            atomic.Bool
	prompter         passwordPrompter // used for password prompting; defaults to session
	lockState        atomic.Int32     // lockStateUnknown, lockStateLocked or lockStateUnlocked
	lockGen          atomic.Uint64    // incremented by Lock/Unlock before their request
	notifyMu         sync.Mutex       // serializes lock-state swaps and listener delivery
	listenersMu      sync.Mutex
	lockListeners    []func(locked bool)
}

const (
	lockStateUnknown int32 = iota
	lockStateLocked
	lockStateUnlocked
)

// OnLockStateChange registers fn to be called whenever the observed vault
// lock state changes. Listeners run synchronously, in transition order, on the
// goroutine that observed the change. They must be fast and must not call
// back into Client. Concurrent Lock/Unlock calls are reported in completion
// order; the next IsLocked corrects any divergence from the server.
func (c *Client) OnLockStateChange(fn func(locked bool)) {
	c.listenersMu.Lock()
	defer c.listenersMu.Unlock()
	c.lockListeners = append(c.lockListeners, fn)
}

// observeLockState records an authoritative lock state from Lock or Unlock.
func (c *Client) observeLockState(locked bool) {
	c.notifyMu.Lock()
	defer c.notifyMu.Unlock()
	c.swapLockStateAndNotify(locked)
}

// observeStatusLockState records a lock state read from /status, unless a
// Lock or Unlock started after gen was read.
func (c *Client) observeStatusLockState(locked bool, gen uint64) {
	c.notifyMu.Lock()
	defer c.notifyMu.Unlock()
	if c.lockGen.Load() != gen {
		return
	}
	c.swapLockStateAndNotify(locked)
}

// swapLockStateAndNotify must be called with notifyMu held.
func (c *Client) swapLockStateAndNotify(locked bool) {
	next := lockStateUnlocked
	if locked {
		next = lockStateLocked
	}
	if c.lockState.Swap(next) == next {
		return
	}
	c.listenersMu.Lock()
	listeners := slices.Clone(c.lockListeners)
	c.listenersMu.Unlock()
	for _, fn := range listeners {
		fn(locked)
	}
}

// NewClient creates a new Bitwarden API client
func NewClient(port int) *Client {
	return NewClientWithConfig(port, DefaultSessionConfig())
}

// NewClientWithConfig creates a new Bitwarden API client with custom session config
func NewClientWithConfig(port int, sessionCfg SessionConfig) *Client {
	c := &Client{
		baseURL: fmt.Sprintf("http://127.0.0.1:%d", port),
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
		session: NewSessionManagerWithConfig(sessionCfg),
	}
	c.autoUnlock.Store(true)
	c.prompter = c.session
	return c
}

// SetAutoUnlock enables or disables automatic unlocking with password prompt.
// When disabled, operations that require an unlocked vault will return ErrVaultLocked.
// This is useful for testing or programmatic control.
func (c *Client) SetAutoUnlock(enabled bool) {
	c.autoUnlock.Store(enabled)
}

// SetDebug enables or disables body-free HTTP error logging.
func (c *Client) SetDebug(enabled bool) {
	c.debug.Store(enabled)
}

// StartServe starts the 'bw serve' process if not already running
// Concurrent callers get the first caller's readiness result, including its context error.
func (c *Client) StartServe(ctx context.Context, port int) error {
	c.mu.Lock()

	// Check if already running; wait for the starting caller's readiness result
	if c.serveCmd != nil && c.serveCmd.Process != nil {
		start := c.serveStart
		c.mu.Unlock()
		select {
		case <-start.done:
			return start.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	// Check if bw is available
	if _, err := exec.LookPath("bw"); err != nil {
		c.mu.Unlock()
		return fmt.Errorf("bitwarden CLI (bw) not found in PATH: %w", err)
	}

	// NOTE: Do not bind the lifetime of the long-running `bw serve` process to the
	// caller-provided context. Callers typically pass a startup timeout context
	// that is canceled after readiness. We use ctx only for readiness checks.
	cmd := exec.Command("bw", "serve", "--hostname", "127.0.0.1", "--port", fmt.Sprintf("%d", port))
	cmd.Stderr = os.Stderr
	// Best-effort backstop against orphaned serve processes: Pdeathsig fires
	// when the spawning OS thread exits, not necessarily the whole process.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}

	// bw serve crashes on unhandled rejections, e.g. a token refresh failing
	// while the network is still down after resume. Log them instead.
	nodeOptions := strings.TrimSpace(os.Getenv("NODE_OPTIONS") + " --unhandled-rejections=warn")
	cmd.Env = append(os.Environ(), "NODE_OPTIONS="+nodeOptions)

	// Pass through session key if available
	sessionKey := c.session.GetSession()
	if sessionKey != "" {
		cmd.Env = append(cmd.Env, "BW_SESSION="+sessionKey)
	}

	if err := cmd.Start(); err != nil {
		c.mu.Unlock()
		return fmt.Errorf("failed to start bw serve: %w", err)
	}

	c.serveCmd = cmd
	c.servePID = cmd.Process.Pid
	c.serveExited = make(chan struct{})
	c.serveErr = nil
	start := &serveStart{done: make(chan struct{})}
	c.serveStart = start
	exited := c.serveExited

	// Unlock before waitForReady (which makes HTTP calls)
	c.mu.Unlock()

	// Spawn goroutine to wait for process exit
	go func() {
		err := cmd.Wait()
		c.mu.Lock()
		c.serveErr = err
		c.serveCmd = nil
		c.servePID = 0
		c.mu.Unlock()
		close(exited)
	}()

	readyErr := c.waitForReady(ctx, exited)
	if readyErr != nil {
		// Readiness failed - stop the process to prevent zombies
		_ = c.Stop()
	}

	start.err = readyErr
	close(start.done)

	return readyErr
}

// ServeExited returns a channel that is closed when the bw serve process
// exits. It returns nil if serve was never started.
func (c *Client) ServeExited() <-chan struct{} {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.serveExited
}

// ServeHealthy returns an error if the bw serve process is not healthy.
// It checks if the process was never started, has exited, or failed readiness.
func (c *Client) ServeHealthy() error {
	c.mu.RLock()
	defer c.mu.RUnlock()

	// Check if serve was never started
	if c.serveCmd == nil && c.servePID == 0 && c.serveExited == nil {
		return fmt.Errorf("bw serve not started")
	}

	// Check if process has exited
	if c.serveErr != nil {
		return fmt.Errorf("bw serve process exited: %w", c.serveErr)
	}

	// Check if process is nil (may have been stopped)
	if c.serveCmd == nil {
		return fmt.Errorf("bw serve process not running")
	}

	return nil
}

// waitForReady waits for the bw serve API to be responsive. It fails as soon
// as exited is closed.
func (c *Client) waitForReady(ctx context.Context, exited <-chan struct{}) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-exited:
			c.mu.RLock()
			serveErr := c.serveErr
			c.mu.RUnlock()
			if serveErr == nil {
				serveErr = errors.New("exit status unknown")
			}
			return fmt.Errorf("bw serve exited before becoming ready: %w", serveErr)
		case <-ticker.C:
			_, err := c.Status(ctx)
			if err == nil {
				return nil
			}
		}
	}
}

// Stop stops the bw serve process gracefully with SIGTERM, then SIGKILL if needed.
// Always waits for the process to exit (reaps zombie). Safe for concurrent callers.
func (c *Client) Stop() error {
	c.mu.Lock()
	cmd := c.serveCmd
	exited := c.serveExited
	pid := c.servePID
	c.mu.Unlock()

	if cmd == nil || cmd.Process == nil {
		return nil
	}

	// Errors mean the process may already be dead; the waits below decide.
	_ = cmd.Process.Signal(syscall.SIGTERM)

	select {
	case <-exited:
		return nil
	case <-time.After(3 * time.Second):
	}

	_ = cmd.Process.Kill()

	select {
	case <-exited:
		return nil
	case <-time.After(1 * time.Second):
		return fmt.Errorf("process %d did not exit after SIGKILL", pid)
	}
}

// Status returns the current vault status
func (c *Client) Status(ctx context.Context) (*StatusResponse, error) {
	resp, err := c.doRequest(ctx, "GET", "/status", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var status StatusResponse
	if err := decodeJSON(resp.Body, &status, "status response"); err != nil {
		return nil, err
	}

	return &status, nil
}

// IsLocked returns whether the vault is currently locked
func (c *Client) IsLocked(ctx context.Context) (bool, error) {
	gen := c.lockGen.Load()
	status, err := c.Status(ctx)
	if err != nil {
		return true, err
	}
	switch status.Data.Template.Status {
	case "locked":
		c.observeStatusLockState(true, gen)
		return true, nil
	case "unlocked":
		c.observeStatusLockState(false, gen)
	}
	return false, nil
}

// IsLockedSafe returns whether the vault is currently locked, defaulting to true on error.
// This is useful for D-Bus property getters that should return a safe default rather than
// surfacing errors. Do not use this where errors should be propagated (e.g., in operations
// that need to know the precise lock state before proceeding).
func (c *Client) IsLockedSafe(ctx context.Context) bool {
	locked, err := c.IsLocked(ctx)
	if err != nil {
		return true // Safe default: assume locked on error
	}
	return locked
}

// Unlock unlocks the vault with the provided password
func (c *Client) Unlock(ctx context.Context, password string) (string, error) {
	c.lockGen.Add(1)
	body, err := jsonBody(UnlockRequest{Password: password})
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/unlock", body)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= http.StatusBadRequest {
		bodyBytes, apiErr := c.consumeHTTPError(resp, "/unlock")
		if resp.StatusCode == http.StatusBadRequest && isInvalidMasterPasswordResponse(bodyBytes) {
			return "", ErrInvalidPassword
		}
		return "", apiErr
	}
	defer resp.Body.Close()

	var result UnlockResponse
	if err := decodeJSON(resp.Body, &result, "unlock response"); err != nil {
		return "", err
	}

	if !result.Success {
		if isInvalidMasterPasswordMessage(result.Data.Message) {
			return "", ErrInvalidPassword
		}
		return "", errors.New("unlock failed")
	}

	// Store the session key
	c.session.SetSession(result.Data.Raw)
	c.observeLockState(false)

	return result.Data.Raw, nil
}

// VerifyMasterPassword prompts once for the master password and checks it
// with a single /unlock attempt. It returns nil, ErrInvalidPassword,
// ErrUserCancelled, or a wrapped backend error. An empty password is rejected
// as ErrInvalidPassword without calling /unlock. On success it unlocks the
// vault if locked, rotates and persists the session key, and fires lock-state
// listeners, exactly like Unlock.
func (c *Client) VerifyMasterPassword(ctx context.Context) error {
	password, notifier, err := c.prompter.PromptForPassword(ctx, "")
	if err != nil {
		return err
	}
	if password == "" {
		err = ErrInvalidPassword
	} else {
		_, err = c.Unlock(ctx, password)
	}
	if notifier != nil {
		msg := ""
		switch {
		case err == nil:
		case errors.Is(err, ErrInvalidPassword):
			msg = "Incorrect password"
		default:
			msg = "Verification failed"
		}
		notifier(err == nil, msg, false)
	}
	if err != nil && !errors.Is(err, ErrInvalidPassword) {
		return fmt.Errorf("failed to verify master password: %w", err)
	}
	return err
}

func isInvalidMasterPasswordMessage(message string) bool {
	message = strings.TrimSpace(message)
	return message == "Invalid master password" || strings.HasPrefix(message, "Invalid master password.")
}

func isInvalidMasterPasswordResponse(body []byte) bool {
	var result struct {
		Message string `json:"message"`
		Data    struct {
			Message string `json:"message"`
		} `json:"data"`
	}
	return json.Unmarshal(body, &result) == nil &&
		(isInvalidMasterPasswordMessage(result.Message) || isInvalidMasterPasswordMessage(result.Data.Message))
}

// Lock locks the vault
func (c *Client) Lock(ctx context.Context) error {
	c.lockGen.Add(1)
	resp, err := c.doRequest(ctx, "POST", "/lock", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	c.session.ClearSession()
	c.observeLockState(true)
	return nil
}

// ensureUnlocked checks if the vault is locked and prompts for unlock if needed.
// Only prompts if autoUnlock is true. Returns ErrVaultLocked if autoUnlock is false.
// Concurrent callers share the result of one unlock attempt.
func (c *Client) ensureUnlocked(ctx context.Context) error {
	if !c.autoUnlock.Load() {
		locked, err := c.IsLocked(ctx)
		if err != nil {
			return fmt.Errorf("failed to check vault status: %w", err)
		}
		if locked {
			return ErrVaultLocked
		}
		return nil
	}

	// Quick check without lock
	locked, err := c.IsLocked(ctx)
	if err != nil {
		return fmt.Errorf("failed to check vault status: %w", err)
	}
	if !locked {
		return nil
	}

	c.unlockFlightMu.Lock()
	if flight := c.unlockFlight; flight != nil {
		hook := c.flightWaiterHook
		c.unlockFlightMu.Unlock()
		if hook != nil {
			hook(flight)
		}
		return c.waitForUnlockFlight(ctx, flight)
	}
	flight := &unlockFlight{done: make(chan struct{})}
	c.unlockFlight = flight
	c.unlockFlightMu.Unlock()

	return c.runUnlockFlight(ctx, flight)
}

func (c *Client) waitForUnlockFlight(ctx context.Context, flight *unlockFlight) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	select {
	case <-flight.done:
	case <-ctx.Done():
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	c.unlockFlightMu.Lock()
	err := flight.err
	c.unlockFlightMu.Unlock()
	return err
}

func (c *Client) runUnlockFlight(ctx context.Context, flight *unlockFlight) (resultErr error) {
	resultErr = fmt.Errorf("unlock flight ended before returning a result: %w", errUnlockFlightAborted)
	defer func() { c.completeUnlockFlight(flight, resultErr) }()

	if err := ctx.Err(); err != nil {
		return err
	}

	// Re-check after becoming owner (another process may have unlocked).
	locked, err := c.IsLocked(ctx)
	if err != nil {
		return fmt.Errorf("failed to check vault status: %w", err)
	}
	if !locked {
		return nil
	}

	// Check if serve is healthy before prompting for password
	if err := c.ServeHealthy(); err != nil {
		return fmt.Errorf("backend not healthy: %w", err)
	}

	// Retry loop for password prompts
	maxRetries := c.session.MaxPasswordRetries()
	if maxRetries <= 0 {
		maxRetries = 3
	}

	var errMsg string
	var notifier ResultNotifier
	defer func() {
		if notifier != nil {
			notifier(false, "Password prompt closed", false)
		}
	}()

	for attempt := 1; attempt <= maxRetries; attempt++ {
		// Check context before prompting
		if err := ctx.Err(); err != nil {
			return err
		}

		var password string
		var nextNotifier ResultNotifier
		var err error

		password, nextNotifier, err = c.prompter.PromptForPassword(ctx, errMsg)
		if err != nil {
			return err // Preserves ErrUserCancelled
		}
		notifier = nextNotifier

		// Unlock the vault
		_, err = c.Unlock(ctx, password)
		if err == nil {
			// Success! Notify the prompter
			if notifier != nil {
				notifier(true, "", false)
				notifier = nil
			}
			return nil
		}

		// Check if this is a password error (retryable)
		if !errors.Is(err, ErrInvalidPassword) {
			// Non-password error (network, API, etc.) - don't retry
			if notifier != nil {
				notifier(false, "Failed to unlock vault", false)
				notifier = nil
			}
			return fmt.Errorf("failed to unlock vault: %w", err)
		}

		// Wrong password - prepare retry message if we have attempts remaining
		remaining := maxRetries - attempt
		if remaining > 0 {
			errMsg = fmt.Sprintf("Incorrect password. %d attempt(s) remaining.", remaining)
			// Notify the prompter about the failure with retry allowed
			if notifier != nil {
				notifier(false, errMsg, true)
			}
		} else {
			// No more retries
			if notifier != nil {
				notifier(false, "Maximum password attempts exceeded", false)
				notifier = nil
			}
		}
	}

	return fmt.Errorf("%w: tried %d times", ErrMaxRetriesExceeded, maxRetries)
}

func (c *Client) completeUnlockFlight(flight *unlockFlight, err error) {
	c.unlockFlightMu.Lock()
	flight.err = err
	close(flight.done)
	if c.unlockFlight == flight {
		c.unlockFlight = nil
	}
	c.unlockFlightMu.Unlock()
}

// withAutoUnlock wraps an operation with auto-unlock logic
func (c *Client) withAutoUnlock(ctx context.Context, fn func() error) error {
	if err := c.ensureUnlocked(ctx); err != nil {
		return err
	}
	return fn()
}

// Sync synchronizes the vault with the server
func (c *Client) Sync(ctx context.Context) error {
	resp, err := c.doRequest(ctx, "POST", "/sync", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}

// listItemsInternal performs the actual ListItems API call
func (c *Client) listItemsInternal(ctx context.Context) ([]Item, error) {
	resp, err := c.doRequest(ctx, "GET", "/list/object/items", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result ListResponse[Item]
	if err := decodeJSON(resp.Body, &result, "items response"); err != nil {
		return nil, err
	}
	if !result.Success {
		return nil, errors.New("list items failed")
	}

	return result.Data.Data, nil
}

// ListItems returns all items in the vault.
// Automatically prompts for unlock if the vault is locked.
func (c *Client) ListItems(ctx context.Context) ([]Item, error) {
	var items []Item
	err := c.withAutoUnlock(ctx, func() error {
		var err error
		items, err = c.listItemsInternal(ctx)
		return err
	})
	return items, err
}

// searchItemsInternal performs the actual SearchItems API call
func (c *Client) searchItemsInternal(ctx context.Context, searchURL string) ([]Item, error) {
	params := url.Values{}
	params.Set("url", searchURL)

	resp, err := c.doRequest(ctx, "GET", "/list/object/items?"+params.Encode(), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result ListResponse[Item]
	if err := decodeJSON(resp.Body, &result, "search response"); err != nil {
		return nil, err
	}

	return result.Data.Data, nil
}

// SearchItems searches for items matching the given URL.
// Automatically prompts for unlock if the vault is locked.
func (c *Client) SearchItems(ctx context.Context, searchURL string) ([]Item, error) {
	var items []Item
	err := c.withAutoUnlock(ctx, func() error {
		var err error
		items, err = c.searchItemsInternal(ctx, searchURL)
		return err
	})
	return items, err
}

// getItemInternal performs the actual GetItem API call
func (c *Client) getItemInternal(ctx context.Context, id string) (*Item, error) {
	resp, err := c.doRequest(ctx, "GET", "/object/item/"+id, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result APIResponse[Item]
	if err := decodeJSON(resp.Body, &result, "item response"); err != nil {
		return nil, err
	}

	return &result.Data, nil
}

// GetItem returns a specific item by ID.
// Automatically prompts for unlock if the vault is locked.
func (c *Client) GetItem(ctx context.Context, id string) (*Item, error) {
	var item *Item
	err := c.withAutoUnlock(ctx, func() error {
		var err error
		item, err = c.getItemInternal(ctx, id)
		return err
	})
	return item, err
}

// createItemInternal performs the actual CreateItem API call
func (c *Client) createItemInternal(ctx context.Context, item CreateItemRequest) (*Item, error) {
	body, err := jsonBody(item)
	if err != nil {
		return nil, err
	}

	resp, err := c.doRequest(ctx, "POST", "/object/item", body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result APIResponse[Item]
	if err := decodeJSON(resp.Body, &result, "create item response"); err != nil {
		return nil, err
	}

	if result.Data.ID == "" {
		return nil, fmt.Errorf("created item has no ID")
	}

	return &result.Data, nil
}

// CreateItem creates a new item in the vault.
// Automatically prompts for unlock if the vault is locked.
func (c *Client) CreateItem(ctx context.Context, item CreateItemRequest) (*Item, error) {
	var result *Item
	err := c.withAutoUnlock(ctx, func() error {
		var err error
		result, err = c.createItemInternal(ctx, item)
		return err
	})
	return result, err
}

// updateItemInternal performs the actual UpdateItem API call
func (c *Client) updateItemInternal(ctx context.Context, id string, item CreateItemRequest) (*Item, error) {
	body, err := jsonBody(item)
	if err != nil {
		return nil, err
	}

	resp, err := c.doRequest(ctx, "PUT", "/object/item/"+id, body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result APIResponse[Item]
	if err := decodeJSON(resp.Body, &result, "update response"); err != nil {
		return nil, err
	}

	return &result.Data, nil
}

// UpdateItem updates an existing item.
// Automatically prompts for unlock if the vault is locked.
func (c *Client) UpdateItem(ctx context.Context, id string, item CreateItemRequest) (*Item, error) {
	var result *Item
	err := c.withAutoUnlock(ctx, func() error {
		var err error
		result, err = c.updateItemInternal(ctx, id, item)
		return err
	})
	return result, err
}

// deleteItemInternal performs the actual DeleteItem API call
func (c *Client) deleteItemInternal(ctx context.Context, id string) error {
	resp, err := c.doRequest(ctx, "DELETE", "/object/item/"+id, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}

// DeleteItem deletes an item by ID.
// Automatically prompts for unlock if the vault is locked.
func (c *Client) DeleteItem(ctx context.Context, id string) error {
	return c.withAutoUnlock(ctx, func() error {
		return c.deleteItemInternal(ctx, id)
	})
}

// listFoldersInternal performs the actual API call without auto-unlock logic.
func (c *Client) listFoldersInternal(ctx context.Context) ([]Folder, error) {
	resp, err := c.doRequest(ctx, "GET", "/list/object/folders", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result ListResponse[Folder]
	if err := decodeJSON(resp.Body, &result, "folders response"); err != nil {
		return nil, err
	}

	return result.Data.Data, nil
}

// ListFolders returns all folders in the vault.
// Automatically prompts for unlock if the vault is locked.
func (c *Client) ListFolders(ctx context.Context) ([]Folder, error) {
	var folders []Folder
	err := c.withAutoUnlock(ctx, func() error {
		var err error
		folders, err = c.listFoldersInternal(ctx)
		return err
	})
	return folders, err
}

// doRequest performs an HTTP request to the Bitwarden API
func (c *Client) doRequest(ctx context.Context, method, path string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode >= 400 {
		_, apiErr := c.consumeHTTPError(resp, path)
		return nil, apiErr
	}

	return resp, nil
}

// consumeHTTPError reads a bounded response body and closes it. Callers may inspect
// the returned bytes, but APIError diagnostics never retain response content.
func (c *Client) consumeHTTPError(resp *http.Response, path string) ([]byte, *APIError) {
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody+1))
	truncated := len(bodyBytes) > maxErrorBody
	if truncated {
		bodyBytes = bodyBytes[:maxErrorBody]
	}

	details := "response body omitted"
	if truncated {
		details += " (truncated)"
	}
	apiErr := &APIError{StatusCode: resp.StatusCode, Path: path, debugBody: details}
	if c.debug.Load() {
		fmt.Fprintf(os.Stderr, "HTTP error %d on %s\n", resp.StatusCode, path)
	}
	return bodyBytes, apiErr
}

// SessionManager returns the session manager for this client
func (c *Client) SessionManager() *SessionManager {
	return c.session
}

// EnsureUnlocked ensures the vault is unlocked.
// If auto-unlock is disabled and the vault is locked, returns ErrVaultLocked.
func (c *Client) EnsureUnlocked(ctx context.Context) error {
	return c.ensureUnlocked(ctx)
}
