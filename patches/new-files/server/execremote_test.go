//go:build unix

package server

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func startTestRemoteExecutor(t *testing.T) (addr, keyFile, execData string) {
	t.Helper()
	dir := t.TempDir()
	keyFile = filepath.Join(dir, "exec.key")
	key := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(keyFile, []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	execData = filepath.Join(dir, "exec-data")
	if err := os.MkdirAll(execData, 0o755); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &remoteExecutorServer{key: []byte(key), dataDir: execData}
	go func() { _ = srv.serve(ln) }()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String(), keyFile, execData
}

func TestRemoteExecutorAuthRejectsWrongKey(t *testing.T) {
	addr, _, _ := startTestRemoteExecutor(t)
	badKey := filepath.Join(t.TempDir(), "bad.key")
	if err := os.WriteFile(badKey, []byte("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := remoteRPC(ctx, addr, badKey, remoteRequest{Op: "which_python"})
	if err == nil {
		t.Fatal("expected HMAC authentication error with wrong key, got nil")
	}
}

func TestRemoteExecutorFileToolsAndConfinement(t *testing.T) {
	addr, keyFile, execData := startTestRemoteExecutor(t)
	cpData := filepath.Join(t.TempDir(), "cp-data")
	runDir := filepath.Join(cpData, "tasks", "1", "main")
	ctx := context.Background()

	// Create run dir via RPC
	if _, err := remoteRPC(ctx, addr, keyFile, remoteRequest{
		Op: "mkdir", CPData: cpData, Dir: runDir,
	}); err != nil {
		t.Fatalf("mkdir rpc: %v", err)
	}

	// Write a file inside runDir via filetool
	writeIn, _ := json.Marshal(map[string]string{
		"file_path": filepath.Join(execData, "tasks", "1", "main", "hello.txt"),
		"content":   "isolated-ok",
	})
	resp, err := remoteRPC(ctx, addr, keyFile, remoteRequest{
		Op: "filetool", CPData: cpData, ToolName: "Write", Dir: runDir, ToolInput: writeIn,
	})
	if err != nil || resp.IsError {
		t.Fatalf("Write filetool failed: err=%v resp=%+v", err, resp)
	}

	// Read it back via confined readfile
	readResp, err := remoteRPC(ctx, addr, keyFile, remoteRequest{
		Op: "readfile", CPData: cpData, Dir: runDir, Path: "hello.txt", MaxBytes: 1024,
	})
	if err != nil || string(readResp.Data) != "isolated-ok" {
		t.Fatalf("readfile failed: err=%v data=%q", err, string(readResp.Data))
	}

	// Attempt path traversal out of workspace: must be refused
	if _, err := remoteRPC(ctx, addr, keyFile, remoteRequest{
		Op: "readfile", CPData: cpData, Dir: runDir, Path: "../../../etc/passwd", MaxBytes: 1024,
	}); err == nil {
		t.Fatal("expected readfile traversal to be refused")
	}
}

func TestRemoteExecutorProbeRejectsSameUIDOnSameKernel(t *testing.T) {
	addr, keyFile, _ := startTestRemoteExecutor(t)
	cpDir := t.TempDir()
	p := ExecPrivilege{Enabled: true, RemoteAddr: addr, RemoteKeyFile: keyFile, CPDataDir: cpDir}
	if err := InstallBashShim(p); err != nil {
		t.Fatalf("InstallBashShim: %v", err)
	}
	err := runRemoteIsolationSelfTest(p, IsolationTargets{
		DataDir: cpDir,
		KeyDir:  filepath.Join(cpDir, "keys"),
	})
	if err == nil {
		t.Fatal("expected remote self-test to FAIL when executor runs under same UID on same kernel")
	}
	if !strings.Contains(err.Error(), "SAME kernel UID") && !strings.Contains(err.Error(), "can read server secret") {
		t.Fatalf("unexpected failure reason: %v", err)
	}
}
