package bitwarden

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/joe/bitwarden-keyring/internal/logging"
	"github.com/joe/bitwarden-keyring/internal/noctalia"
)

// ErrUserCancelled indicates the user cancelled the password prompt
var ErrUserCancelled = errors.New("user cancelled password prompt")

// ErrNoSecurePromptAvailable indicates no secure password prompt methods are available
var ErrNoSecurePromptAvailable = errors.New("no secure password prompt available (only dmenu found, use --allow-insecure-prompts to enable)")

// isUserCancelled checks if the error indicates user cancelled the prompt.
// CLI tools like zenity, kdialog, rofi exit with code 1 when cancelled.
// Zenity also exits with code 5 on timeout, which we treat as cancellation.
func isUserCancelled(err error) bool {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code := exitErr.ExitCode()
		return code == 1 || code == 5 // 1=cancel, 5=timeout (zenity)
	}
	return false
}

// runPromptCommand executes a GUI prompt command and returns its output without the trailing line ending.
// If the command fails with a user cancellation (exit code 1 or 5), it returns ErrUserCancelled.
func runPromptCommand(cmd *exec.Cmd) (string, error) {
	output, err := cmd.Output()
	if err != nil {
		if isUserCancelled(err) {
			return "", ErrUserCancelled
		}
		return "", err
	}
	return trimLineEnding(string(output)), nil
}

// trimLineEnding removes a single trailing "\n" and then a single trailing "\r",
// preserving any other whitespace that may be part of a password.
func trimLineEnding(s string) string {
	s = strings.TrimSuffix(s, "\n")
	return strings.TrimSuffix(s, "\r")
}

// promptEnv returns the process environment without BW_SESSION so prompt tools never see the session key.
func promptEnv() []string {
	env := os.Environ()
	filtered := make([]string, 0, len(env))
	for _, entry := range env {
		if !strings.HasPrefix(entry, "BW_SESSION=") {
			filtered = append(filtered, entry)
		}
	}
	return filtered
}

// maxSessionFileSize caps how much of the session file is read.
const maxSessionFileSize = 4096

// commandExists checks if a command is available in PATH
func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// SessionConfig configures the SessionManager behavior
type SessionConfig struct {
	// NoctaliaEnabled enables Noctalia UI integration for password prompts
	NoctaliaEnabled bool
	// NoctaliaTimeout is the timeout for Noctalia password prompts
	NoctaliaTimeout time.Duration
	// AllowInsecurePrompts allows using insecure prompt methods like dmenu (default: false)
	AllowInsecurePrompts bool
	// SystemdAskPasswordPath is an optional absolute path to systemd-ask-password
	SystemdAskPasswordPath string
	// SessionStore specifies where to store the session: "memory" or "file" (default: "memory")
	SessionStore string
	// SessionFile is the path to the session file (used when SessionStore is "file")
	SessionFile string
	// MaxPasswordRetries is the maximum number of password attempts before giving up (default: 3)
	MaxPasswordRetries int
}

// DefaultSessionConfig returns a SessionConfig with default values
func DefaultSessionConfig() SessionConfig {
	return SessionConfig{
		NoctaliaEnabled:        false,
		NoctaliaTimeout:        noctalia.DefaultTimeout,
		AllowInsecurePrompts:   false,
		SystemdAskPasswordPath: "",
		SessionStore:           "memory",
		SessionFile:            "",
		MaxPasswordRetries:     3,
	}
}

// SessionManager handles Bitwarden session key management
type SessionManager struct {
	sessionKey             string
	mu                     sync.RWMutex
	noctaliaClient         *noctalia.Client
	noctaliaEnabled        bool
	noctaliaTimeout        time.Duration
	noctaliaSession        *noctalia.PasswordSession // Active Noctalia session for retry support
	noctaliaMu             sync.Mutex
	fileMu                 sync.Mutex // serializes session-file I/O
	allowInsecurePrompts   bool
	systemdAskPasswordPath string
	pathDiscoveryWarned    bool
	sessionStore           string
	sessionFile            string
	maxPasswordRetries     int
}

// NewSessionManager creates a new session manager with default config
func NewSessionManager() *SessionManager {
	return NewSessionManagerWithConfig(DefaultSessionConfig())
}

// NewSessionManagerWithConfig creates a new session manager with the given config
func NewSessionManagerWithConfig(cfg SessionConfig) *SessionManager {
	var client *noctalia.Client
	if cfg.NoctaliaEnabled {
		timeout := normalizeNoctaliaTimeout(cfg.NoctaliaTimeout)
		client = noctalia.NewClient(noctalia.WithTimeout(timeout))
	}
	return newSessionManager(cfg, client)
}

func newSessionManagerWithNoctaliaClient(cfg SessionConfig, client *noctalia.Client) *SessionManager {
	return newSessionManager(cfg, client)
}

func newSessionManager(cfg SessionConfig, client *noctalia.Client) *SessionManager {
	maxRetries := cfg.MaxPasswordRetries
	if maxRetries <= 0 {
		maxRetries = 3
	}

	sm := &SessionManager{
		noctaliaClient:         client,
		noctaliaEnabled:        cfg.NoctaliaEnabled,
		noctaliaTimeout:        normalizeNoctaliaTimeout(cfg.NoctaliaTimeout),
		allowInsecurePrompts:   cfg.AllowInsecurePrompts,
		systemdAskPasswordPath: cfg.SystemdAskPasswordPath,
		sessionStore:           cfg.SessionStore,
		sessionFile:            cfg.SessionFile,
		maxPasswordRetries:     maxRetries,
	}

	// Default to "memory" if not specified
	if sm.sessionStore == "" {
		sm.sessionStore = "memory"
	}

	// Try to load session from environment or file
	sm.loadSession()
	return sm
}

func normalizeNoctaliaTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return noctalia.DefaultTimeout
	}
	return timeout
}

// GetSession returns the current session key
func (sm *SessionManager) GetSession() string {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.sessionKey
}

// SetSession stores the session key
func (sm *SessionManager) SetSession(key string) {
	// Lock order: fileMu then mu, so file state follows the same order as memory updates.
	sm.fileMu.Lock()
	defer sm.fileMu.Unlock()
	sm.mu.Lock()
	sm.sessionKey = key
	sm.mu.Unlock()
	// Only persist to file if SessionStore is "file"
	if sm.sessionStore == "file" {
		sm.saveSessionToFile(key)
	}
}

// ClearSession clears the stored session key
func (sm *SessionManager) ClearSession() {
	// Lock order: fileMu then mu, so file state follows the same order as memory updates.
	sm.fileMu.Lock()
	defer sm.fileMu.Unlock()
	sm.mu.Lock()
	sm.sessionKey = ""
	sm.mu.Unlock()
	// Only delete file if SessionStore is "file"
	if sm.sessionStore == "file" {
		sm.deleteSessionFile()
	}
}

// HasSession returns whether a session key is available
func (sm *SessionManager) HasSession() bool {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.sessionKey != ""
}

// SystemdAskPasswordPath returns the configured path for systemd-ask-password.
func (sm *SessionManager) SystemdAskPasswordPath() string {
	return sm.systemdAskPasswordPath
}

// MaxPasswordRetries returns the maximum number of password retry attempts.
func (sm *SessionManager) MaxPasswordRetries() int {
	return sm.maxPasswordRetries
}

// loadSession attempts to load session from environment or file
func (sm *SessionManager) loadSession() {
	// First check environment variable
	if envSession := os.Getenv("BW_SESSION"); envSession != "" {
		sm.sessionKey = envSession
		return
	}

	// Only try to load from file if SessionStore is "file"
	if sm.sessionStore != "file" {
		return
	}

	// Try to load from session file
	sessionFile := sm.getSessionFilePath()

	// O_NOFOLLOW rejects symlinks; O_NONBLOCK avoids hanging on a FIFO.
	f, err := os.OpenFile(sessionFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			logging.L.Warn("session file is a symlink, rejecting", "path", sessionFile)
		}
		return // File doesn't exist or can't be accessed
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return
	}
	if !fi.Mode().IsRegular() {
		logging.L.Warn("session file is not a regular file, ignoring", "path", sessionFile)
		return
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		logging.L.Warn("session file is not owned by current user, ignoring", "path", sessionFile)
		return
	}
	if perm := fi.Mode().Perm(); perm&0077 != 0 {
		logging.L.Warn("session file has insecure permissions, ignoring", "path", sessionFile, "mode", fmt.Sprintf("%04o", perm))
		return
	}

	data, err := io.ReadAll(io.LimitReader(f, maxSessionFileSize+1))
	if err != nil {
		return
	}
	if len(data) > maxSessionFileSize {
		logging.L.Warn("session file exceeds maximum size, ignoring", "path", sessionFile, "max", maxSessionFileSize)
		return
	}
	sm.sessionKey = strings.TrimSpace(string(data))
}

// getSessionFilePath returns the path to the session file
func (sm *SessionManager) getSessionFilePath() string {
	// Use configured path if provided
	if sm.sessionFile != "" {
		return sm.sessionFile
	}

	configDir, err := os.UserConfigDir()
	if err != nil {
		configDir = os.Getenv("HOME")
	}
	return filepath.Join(configDir, "bitwarden-keyring", "session")
}

// saveSessionToFile persists the session key to a file
func (sm *SessionManager) saveSessionToFile(key string) {
	sessionFile := sm.getSessionFilePath()
	dir := filepath.Dir(sessionFile)

	// Check if the parent directory is a symlink (security check)
	if dirInfo, err := os.Lstat(dir); err == nil {
		if dirInfo.Mode()&os.ModeSymlink != 0 {
			logging.L.Warn("session directory is a symlink, refusing to save", "path", dir)
			return
		}
	}

	// Create directory if it doesn't exist
	if err := os.MkdirAll(dir, 0700); err != nil {
		return
	}

	// Check directory permissions for security
	dirInfo, err := os.Stat(dir)
	if err == nil {
		mode := dirInfo.Mode().Perm()
		// Warn if directory has group or world write permissions
		if mode&0022 != 0 {
			logging.L.Warn("session directory has insecure permissions (group/world-writable)", "path", dir, "mode", fmt.Sprintf("%04o", mode))
		}
	}

	// Write to a temp file in the same directory, then atomically rename into place.
	// Rename replaces a symlink at sessionFile rather than following it.
	tmp, err := os.CreateTemp(dir, ".session-*")
	if err != nil {
		logging.L.Warn("failed to create temp session file", "error", err)
		return
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0600); err != nil {
		logging.L.Warn("failed to set session file permissions", "error", err)
		return
	}
	if _, err := tmp.WriteString(key); err != nil {
		logging.L.Warn("failed to write session file", "error", err)
		return
	}
	if err := tmp.Sync(); err != nil {
		logging.L.Warn("failed to sync session file", "error", err)
		return
	}
	if err := tmp.Close(); err != nil {
		logging.L.Warn("failed to close session file", "error", err)
		return
	}
	if err := os.Rename(tmpName, sessionFile); err != nil {
		logging.L.Warn("failed to replace session file", "error", err)
		return
	}
	committed = true
}

// deleteSessionFile removes the session file
func (sm *SessionManager) deleteSessionFile() {
	sessionFile := sm.getSessionFilePath()
	_ = os.Remove(sessionFile)
}

// promptMethod represents a password prompt method
type promptMethod struct {
	name string
}

// getPromptOrder returns the ordered list of prompt methods to try based on config
func getPromptOrder(cfg SessionConfig) []promptMethod {
	var prompts []promptMethod

	// 1. Noctalia (if enabled)
	if cfg.NoctaliaEnabled {
		prompts = append(prompts, promptMethod{name: "noctalia"})
	}

	// 2. zenity (GNOME/GTK GUI)
	prompts = append(prompts, promptMethod{name: "zenity"})

	// 3. kdialog (KDE GUI)
	prompts = append(prompts, promptMethod{name: "kdialog"})

	// 4. rofi (tiling WM GUI)
	prompts = append(prompts, promptMethod{name: "rofi"})

	// 5. systemd-ask-password (TTY/console fallback)
	prompts = append(prompts, promptMethod{name: "systemd-ask-password"})

	// 6. dmenu (only if AllowInsecurePrompts)
	if cfg.AllowInsecurePrompts {
		prompts = append(prompts, promptMethod{name: "dmenu"})
	}

	return prompts
}

// PromptForPassword prompts the user for their master password using a GUI dialog.
// If errMsg is non-empty, it's displayed as part of the prompt (for retry feedback).
// It tries various GUI methods, falling back through the chain in order of security.
// Returns the password, an optional ResultNotifier for two-phase communication, and an error.
func (sm *SessionManager) PromptForPassword(ctx context.Context, errMsg string) (string, ResultNotifier, error) {
	// Build minimal config from session manager fields
	cfg := SessionConfig{
		NoctaliaEnabled:      sm.noctaliaEnabled,
		AllowInsecurePrompts: sm.allowInsecurePrompts,
	}

	// Get the ordered list of prompts to try
	prompts := getPromptOrder(cfg)

	// Log one-time warning about PATH discovery (before trying any prompt)
	if !sm.pathDiscoveryWarned {
		logging.L.Debug("using PATH discovery for prompt tools - consider specifying absolute paths")
		sm.pathDiscoveryWarned = true
	}

	// Try each prompt method in order
	for _, method := range prompts {
		if err := ctx.Err(); err != nil {
			return "", nil, err
		}
		switch method.name {
		case "noctalia":
			if sm.noctaliaClient == nil {
				continue
			}
			password, notifier, err := sm.promptNoctalia(ctx, errMsg)
			if err == nil {
				return password, notifier, nil
			}
			if ctx.Err() != nil {
				return "", nil, ctx.Err()
			}
			if errors.Is(err, noctalia.ErrCancelled) {
				// User explicitly cancelled - don't try fallback methods
				return "", nil, ErrUserCancelled
			}
			if !errors.Is(err, noctalia.ErrPluginUnavailable) {
				// Only log non-connection errors (connection errors just mean agent isn't running)
				logging.L.Info("noctalia prompt failed, trying fallback methods", "error", err)
			}

		case "zenity":
			if !commandExists("zenity") {
				continue
			}
			password, err := sm.promptZenity(ctx, errMsg)
			if err == nil {
				return password, nil, nil
			}
			if errors.Is(err, ErrUserCancelled) {
				return "", nil, err
			}

		case "kdialog":
			if !commandExists("kdialog") {
				continue
			}
			password, err := sm.promptKDialog(ctx, errMsg)
			if err == nil {
				return password, nil, nil
			}
			if errors.Is(err, ErrUserCancelled) {
				return "", nil, err
			}

		case "rofi":
			if !commandExists("rofi") {
				continue
			}
			password, err := sm.promptRofi(ctx, errMsg)
			if err == nil {
				return password, nil, nil
			}
			if errors.Is(err, ErrUserCancelled) {
				return "", nil, err
			}

		case "systemd-ask-password":
			if !commandExists("systemd-ask-password") {
				continue
			}
			password, err := sm.promptSystemd(ctx, errMsg)
			if err == nil {
				return password, nil, nil
			}
			if errors.Is(err, ErrUserCancelled) {
				return "", nil, err
			}

		case "dmenu":
			if !commandExists("dmenu") {
				continue
			}
			password, err := sm.promptDmenu(ctx, errMsg)
			if err == nil {
				return password, nil, nil
			}
			if errors.Is(err, ErrUserCancelled) {
				return "", nil, err
			}

		default:
			logging.L.Debug("unknown prompt method, skipping", "method", method.name)
		}
		if err := ctx.Err(); err != nil {
			return "", nil, err
		}
	}

	// Check if only dmenu is available but not allowed (special error case)
	if !cfg.AllowInsecurePrompts && commandExists("dmenu") {
		return "", nil, ErrNoSecurePromptAvailable
	}

	return "", nil, fmt.Errorf("no password prompt method available (install zenity, kdialog, rofi, or systemd-ask-password)")
}

// promptNoctalia uses the Noctalia agent for a password dialog with two-phase retry support.
// Returns the password, a notifier function for sending results, and an error.
func (sm *SessionManager) promptNoctalia(ctx context.Context, errMsg string) (string, ResultNotifier, error) {
	if sm.noctaliaClient == nil {
		return "", nil, noctalia.ErrPluginUnavailable
	}

	// Check if we have an existing session waiting for retry
	sm.noctaliaMu.Lock()
	session := sm.noctaliaSession
	sm.noctaliaMu.Unlock()
	if session != nil && errMsg != "" {
		// Wait for the user to enter a new password on the existing session
		password, err := session.WaitForRetry(ctx, sm.noctaliaTimeout)
		if err != nil {
			sm.clearNoctaliaSession(session)
			if errors.Is(err, noctalia.ErrCancelled) {
				return "", nil, err
			}
			// Session failed, will need to create a new one on next attempt
			return "", nil, err
		}

		return password, sm.noctaliaNotifier(session), nil
	}

	// Create a new session
	ctx, cancel := context.WithTimeout(ctx, sm.noctaliaTimeout)
	defer cancel()

	message := "Enter your Bitwarden Master Password:"
	if errMsg != "" {
		message = errMsg + "\n" + message
	}

	password, session, err := sm.noctaliaClient.RequestPasswordWithSession(ctx, "Bitwarden Keyring", message)
	if err != nil {
		return "", nil, err
	}

	// Store the session for potential retry
	sm.noctaliaMu.Lock()
	sm.noctaliaSession = session
	sm.noctaliaMu.Unlock()

	return password, sm.noctaliaNotifier(session), nil
}

func (sm *SessionManager) noctaliaNotifier(session *noctalia.PasswordSession) ResultNotifier {
	var notifierMu sync.Mutex
	return func(success bool, errMsg string, allowRetry bool) {
		notifierMu.Lock()
		defer notifierMu.Unlock()

		err := session.SendResult(success, errMsg, allowRetry)
		if err != nil || success || !allowRetry {
			_ = session.Close()
			sm.clearNoctaliaSession(session)
		}
	}
}

func (sm *SessionManager) clearNoctaliaSession(session *noctalia.PasswordSession) {
	sm.noctaliaMu.Lock()
	if sm.noctaliaSession == session {
		sm.noctaliaSession = nil
	}
	sm.noctaliaMu.Unlock()
}

// promptZenity uses zenity for a GTK password dialog
func (sm *SessionManager) promptZenity(ctx context.Context, errMsg string) (string, error) {
	text := "Enter your Bitwarden Master Password:"
	if errMsg != "" {
		text = errMsg + "\n" + text
	}
	cmd := exec.CommandContext(ctx, "zenity",
		"--password",
		"--title=Bitwarden Keyring",
		"--text="+text,
		"--timeout=120",
	)
	cmd.Env = promptEnv()
	return runPromptCommand(cmd)
}

// promptKDialog uses kdialog for a KDE password dialog
func (sm *SessionManager) promptKDialog(ctx context.Context, errMsg string) (string, error) {
	message := "Enter your Bitwarden Master Password:"
	if errMsg != "" {
		message = errMsg + "\n" + message
	}
	cmd := exec.CommandContext(ctx, "kdialog",
		"--password",
		message,
		"--title", "Bitwarden Keyring",
	)
	cmd.Env = promptEnv()
	return runPromptCommand(cmd)
}

// promptRofi uses rofi in dmenu mode for password input
func (sm *SessionManager) promptRofi(ctx context.Context, errMsg string) (string, error) {
	args := []string{
		"-dmenu",
		"-password",
		"-p", "Bitwarden Master Password",
		"-theme-str", "entry { placeholder: \"\"; }",
	}
	if errMsg != "" {
		args = append(args, "-mesg", errMsg)
	}
	cmd := exec.CommandContext(ctx, "rofi", args...)
	cmd.Env = promptEnv()
	return runPromptCommand(cmd)
}

// promptDmenu uses dmenu for password input (no masking, less secure)
func (sm *SessionManager) promptDmenu(ctx context.Context, errMsg string) (string, error) {
	prompt := "Bitwarden Master Password:"
	if errMsg != "" {
		prompt = errMsg + " - " + prompt
	}
	cmd := exec.CommandContext(ctx, "dmenu",
		"-p", prompt,
		"-nf", "#000000",
		"-nb", "#000000", // Black on black to "hide" input
	)
	cmd.Stdin = strings.NewReader("") // Empty input
	cmd.Env = promptEnv()
	output, err := cmd.Output()
	if err != nil {
		if isUserCancelled(err) {
			return "", ErrUserCancelled
		}
		return "", err
	}
	return trimLineEnding(string(output)), nil
}

// promptSystemd uses systemd-ask-password for password input
func (sm *SessionManager) promptSystemd(ctx context.Context, errMsg string) (string, error) {
	cmdPath := "systemd-ask-password"
	if sm.systemdAskPasswordPath != "" {
		cmdPath = sm.systemdAskPasswordPath
	}
	prompt := "Bitwarden Master Password:"
	if errMsg != "" {
		prompt = errMsg + " - " + prompt
	}
	cmd := exec.CommandContext(ctx, cmdPath,
		"--timeout=120",
		"--icon=dialog-password",
		prompt,
	)
	cmd.Env = promptEnv()
	return runPromptCommand(cmd)
}
