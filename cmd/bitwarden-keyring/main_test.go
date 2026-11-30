package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestParseComponents(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		wantSecrets bool
		wantSSH     bool
		wantErr     bool
	}{
		{
			name:        "empty enables all",
			input:       "",
			wantSecrets: true,
			wantSSH:     true,
			wantErr:     false,
		},
		{
			name:        "secrets only",
			input:       "secrets",
			wantSecrets: true,
			wantSSH:     false,
			wantErr:     false,
		},
		{
			name:        "ssh only",
			input:       "ssh",
			wantSecrets: false,
			wantSSH:     true,
			wantErr:     false,
		},
		{
			name:        "both components",
			input:       "ssh,secrets",
			wantSecrets: true,
			wantSSH:     true,
			wantErr:     false,
		},
		{
			name:        "both components reversed order",
			input:       "secrets,ssh",
			wantSecrets: true,
			wantSSH:     true,
			wantErr:     false,
		},
		{
			name:        "whitespace handling",
			input:       " secrets , ssh ",
			wantSecrets: true,
			wantSSH:     true,
			wantErr:     false,
		},
		{
			name:        "leading comma",
			input:       ",secrets",
			wantSecrets: true,
			wantSSH:     false,
			wantErr:     false,
		},
		{
			name:        "trailing comma",
			input:       "ssh,",
			wantSecrets: false,
			wantSSH:     true,
			wantErr:     false,
		},
		{
			name:        "multiple commas",
			input:       "secrets,,ssh",
			wantSecrets: true,
			wantSSH:     true,
			wantErr:     false,
		},
		{
			name:    "unknown component",
			input:   "invalid",
			wantErr: true,
		},
		{
			name:    "valid and invalid mixed",
			input:   "secrets,invalid",
			wantErr: true,
		},
		{
			name:    "only commas",
			input:   ",,,",
			wantErr: true,
		},
		{
			name:    "only whitespace and commas",
			input:   " , , ",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseComponents(tt.input)

			if tt.wantErr {
				if err == nil {
					t.Errorf("parseComponents(%q) expected error, got nil", tt.input)
				}
				return
			}

			if err != nil {
				t.Errorf("parseComponents(%q) unexpected error: %v", tt.input, err)
				return
			}

			if got["secrets"] != tt.wantSecrets {
				t.Errorf("parseComponents(%q) secrets = %v, want %v", tt.input, got["secrets"], tt.wantSecrets)
			}
			if got["ssh"] != tt.wantSSH {
				t.Errorf("parseComponents(%q) ssh = %v, want %v", tt.input, got["ssh"], tt.wantSSH)
			}
		})
	}
}

func TestConfigNoSSHEnvExport_DefaultsFalse(t *testing.T) {
	cfg := Config{}
	if cfg.NoSSHEnvExport {
		t.Error("NoSSHEnvExport should default to false")
	}
}

func TestValidComponentsList(t *testing.T) {
	list := validComponentsList()

	// Should be sorted alphabetically
	want := "secrets, ssh"
	if list != want {
		t.Errorf("validComponentsList() = %q, want %q", list, want)
	}
}

func TestRun_ConfigError(t *testing.T) {
	tests := []struct {
		name           string
		args           []string
		wantErrContain string
	}{
		{
			name:           "invalid component",
			args:           []string{"--components=invalid"},
			wantErrContain: "configuration error",
		},
		{
			name:           "invalid session store",
			args:           []string{"--session-store=invalid"},
			wantErrContain: "configuration error",
		},
		{
			name:           "relative systemd path",
			args:           []string{"--systemd-ask-password-path=relative/path"},
			wantErrContain: "configuration error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := run(tt.args)

			if err == nil {
				t.Error("run() expected error for invalid config, got nil")
				return
			}

			if !strings.Contains(err.Error(), tt.wantErrContain) {
				t.Errorf("run() error = %v, want error containing %q", err, tt.wantErrContain)
			}
		})
	}
}

// mockBwReadyScript records its PID in $BW_PID_FILE, then serves /status
// (status "locked") on the requested port.
const mockBwReadyScript = `#!/usr/bin/env bash
set -euo pipefail
port=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --port) port="$2"; shift 2 ;;
    *) shift ;;
  esac
done
echo $$ > "$BW_PID_FILE"
export BW_SHIM_PORT="$port"
exec python3 - <<'PY'
import http.server, json, os, socketserver

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/status":
            body = json.dumps({"success": True, "data": {"template": {"status": "locked"}}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format, *args):
        return

socketserver.TCPServer.allow_reuse_address = True
with socketserver.TCPServer(("127.0.0.1", int(os.environ["BW_SHIM_PORT"])), Handler) as httpd:
    httpd.serve_forever()
PY
`

// mockBwNeverReadyScript records its PID in $BW_PID_FILE and never becomes ready.
const mockBwNeverReadyScript = `#!/usr/bin/env bash
echo $$ > "$BW_PID_FILE"
exec sleep 60
`

// installMockBw installs script as `bw` on PATH, isolates user and session
// state, and returns the path of the PID file the script writes.
func installMockBw(t *testing.T, script string) string {
	t.Helper()
	shimDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(shimDir, "bw"), []byte(script), 0o755); err != nil {
		t.Fatalf("write bw shim: %v", err)
	}
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	t.Setenv("BW_SESSION", "")
	t.Setenv("BITWARDEN_KEYRING_NOCTALIA", "")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
	pidFile := filepath.Join(t.TempDir(), "bw.pid")
	t.Setenv("BW_PID_FILE", pidFile)
	t.Cleanup(func() {
		if pid, ok := readMockBwPID(pidFile); ok {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	return pidFile
}

func readMockBwPID(pidFile string) (int, bool) {
	data, err := os.ReadFile(pidFile)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	return pid, err == nil && pid > 0
}

// waitForMockBwPID fails the test if the mock has not written its PID within 5s.
func waitForMockBwPID(t *testing.T, pidFile string) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if pid, ok := readMockBwPID(pidFile); ok {
			return pid
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("mock bw did not write PID file %s within 5s", pidFile)
	return 0
}

// waitForProcessGone reports whether pid stops existing within timeout.
func waitForProcessGone(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

func TestRun_StartFailureStopsBackend(t *testing.T) {
	// Given a bw serve mock that becomes ready and an unreachable session bus
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	pidFile := installMockBw(t, mockBwReadyScript)

	// When run fails to start the secret service
	actualErr := run([]string{"--components=secrets", "--bw-start-timeout=5s"})

	// Then run returns the error and bw serve no longer runs
	if actualErr == nil {
		t.Fatal("run() error = nil, want start error")
	}
	pid := waitForMockBwPID(t, pidFile)
	if !waitForProcessGone(pid, 5*time.Second) {
		t.Fatalf("mock bw serve (pid %d) still running after run() returned", pid)
	}
}

// mockBwIgnoresTermScript is mockBwReadyScript, but bw serve records SIGTERM in
// $BW_TERM_FILE and keeps running, which holds startup-failure cleanup open.
var mockBwIgnoresTermScript = strings.Replace(mockBwReadyScript,
	"import http.server, json, os, socketserver\n",
	"import http.server, json, os, signal, socketserver\n"+
		"signal.signal(signal.SIGTERM, lambda *_: open(os.environ[\"BW_TERM_FILE\"], \"w\").close())\n", 1)

// TestRunHelperProcess runs run() in a child process for signal tests.
func TestRunHelperProcess(t *testing.T) {
	if os.Getenv("BWK_RUN_HELPER") != "1" {
		t.Skip("helper process")
	}
	if err := run(strings.Split(os.Getenv("BWK_RUN_ARGS"), "\n")); err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

func TestRun_SignalDuringStartupFailureCleanupExitsWithError(t *testing.T) {
	// Given a run whose secret service fails to start and whose cleanup is still stopping bw serve
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	if !strings.Contains(mockBwIgnoresTermScript, "BW_TERM_FILE") {
		t.Fatal("mock script patch did not apply")
	}
	installMockBw(t, mockBwIgnoresTermScript)
	termFile := filepath.Join(t.TempDir(), "term")
	cmd := exec.Command(os.Args[0], "-test.run=^TestRunHelperProcess$")
	cmd.Env = append(os.Environ(), "BWK_RUN_HELPER=1", "BW_TERM_FILE="+termFile,
		"BWK_RUN_ARGS=--components=secrets\n--bw-start-timeout=5s")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(termFile); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			t.Fatal("cleanup did not stop bw serve within 10s")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// When the process receives SIGTERM during that cleanup (as systemd sends once the bus name is released)
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM: %v", err)
	}

	// Then the process finishes cleanup and exits with status 1 instead of dying from the signal
	err := cmd.Wait()
	exitErr, ok := errors.AsType[*exec.ExitError](err)
	if !ok {
		t.Fatalf("helper exit = %v, want exit status 1", err)
	}
	if status := exitErr.Sys().(syscall.WaitStatus); status.Signaled() || status.ExitStatus() != 1 {
		t.Fatalf("helper wait status = %v, want exit status 1", exitErr)
	}
}

func TestRun_SignalDuringStartupStopsBackend(t *testing.T) {
	// Given run waiting for a bw serve mock that never becomes ready
	pidFile := installMockBw(t, mockBwNeverReadyScript)
	inputSocket := filepath.Join(t.TempDir(), "ssh.sock")
	runErr := make(chan error, 1)
	go func() {
		runErr <- run([]string{"--components=ssh", "--bw-start-timeout=60s", "--no-ssh-env-export", "--ssh-socket=" + inputSocket})
	}()
	pid := waitForMockBwPID(t, pidFile)
	select {
	case err := <-runErr:
		t.Fatalf("run() returned before SIGTERM was sent: %v", err)
	default:
	}

	// When the process receives SIGTERM
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM: %v", err)
	}

	// Then run returns promptly with the cancelled start and bw serve no longer runs
	select {
	case actualErr := <-runErr:
		if !errors.Is(actualErr, context.Canceled) {
			t.Fatalf("run() error = %v, want error wrapping context.Canceled", actualErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run() did not return within 5s after SIGTERM")
	}
	if !waitForProcessGone(pid, 5*time.Second) {
		t.Fatalf("mock bw serve (pid %d) still running after run() returned", pid)
	}
}
