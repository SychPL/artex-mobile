//go:build unix

package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	// execRemoteDaemonArg starts the binary as the isolated remote executor daemon:
	// artex __artex-executor -listen 127.0.0.1:7461 -key-file <path> -data <dir>
	execRemoteDaemonArg = "__artex-executor"

	// Environment variables read by the PATH bash shim and MCP drop shim when
	// running in remote executor mode. None of these are on executorEnvNames,
	// so sealExecutorEnv() strips them before sending env to the executor.
	envExecRemoteAddr    = "ARTEX_EXEC_REMOTE_ADDR"
	envExecRemoteKeyFile = "ARTEX_EXEC_REMOTE_KEY_FILE"
	envExecRemoteCPData  = "ARTEX_EXEC_REMOTE_CP_DATA"

	remoteHandshakeDomain = "artex-exec-v1"
	remoteMaxFrameBytes   = 16 << 20 // 16 MiB per frame
	remoteDialTimeout     = 10 * time.Second
)

const (
	frameReq      byte = 1
	frameStdin    byte = 2
	frameStdout   byte = 3
	frameStderr   byte = 4
	frameSignal   byte = 5
	frameWinsize  byte = 6
	frameStdinEOF byte = 7
	frameExit     byte = 8
	frameResp     byte = 9
	frameError    byte = 10
)

type remoteRequest struct {
	Op        string            `json:"op"`
	Argv      []string          `json:"argv,omitempty"`
	Env       []string          `json:"env,omitempty"`
	Cwd       string            `json:"cwd,omitempty"`
	CPData    string            `json:"cp_data,omitempty"`
	PTY       bool              `json:"pty,omitempty"`
	Rows      uint16            `json:"rows,omitempty"`
	Cols      uint16            `json:"cols,omitempty"`
	Interp    string            `json:"interp,omitempty"`
	Script    string            `json:"script,omitempty"`
	TimeoutMs int64             `json:"timeout_ms,omitempty"`
	ToolName  string            `json:"tool_name,omitempty"`
	ToolInput json.RawMessage   `json:"tool_input,omitempty"`
	Dir       string            `json:"dir,omitempty"`
	Path      string            `json:"path,omitempty"`
	MaxBytes  int64             `json:"max_bytes,omitempty"`
	Data      []byte            `json:"data,omitempty"`
	ProbeSpec *remoteProbeSpec  `json:"probe_spec,omitempty"`
	Extra     map[string]string `json:"extra,omitempty"`
}

type remoteResponse struct {
	OK          bool               `json:"ok"`
	Error       string             `json:"error,omitempty"`
	ExitCode    int                `json:"exit_code,omitempty"`
	Text        string             `json:"text,omitempty"`
	IsError     bool               `json:"is_error,omitempty"`
	Capture     bool               `json:"capture,omitempty"`
	Data        []byte             `json:"data,omitempty"`
	ProbeReport *remoteProbeReport `json:"probe_report,omitempty"`
}

type remoteProbeFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256,omitempty"`
}

type remoteProbeSpec struct {
	ServerPID    int                `json:"server_pid"`
	ServerUID    int                `json:"server_uid"`
	CanaryToken  string             `json:"canary_token"`
	WriteCanary  string             `json:"write_canary"`
	CPData       string             `json:"cp_data"`
	Unreadable   []remoteProbeFile  `json:"unreadable,omitempty"`
	Unwritable   []string           `json:"unwritable,omitempty"`
	DB           []isolationProbeDB `json:"db,omitempty"`
}

type remoteProbeReport struct {
	UID            int      `json:"uid"`
	GID            int      `json:"gid"`
	PID            int      `json:"pid"`
	Groups         []int    `json:"groups,omitempty"`
	BootID         string   `json:"boot_id,omitempty"`
	CreatedWrites  []string `json:"created_writes,omitempty"`
	Failures       []string `json:"failures,omitempty"`
}

// loadRemoteKey reads and validates the shared HMAC key from keyFile.
func loadRemoteKey(keyFile string) ([]byte, error) {
	raw, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("read remote executor key file %s: %w", keyFile, err)
	}
	key := bytes.TrimSpace(raw)
	if len(key) < 32 {
		return nil, fmt.Errorf("remote executor key in %s is too short (%d bytes; need at least 32)", keyFile, len(key))
	}
	return key, nil
}

func computeHandshakeMAC(key []byte, role string, clientNonce, serverNonce []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(remoteHandshakeDomain))
	mac.Write([]byte("|"))
	mac.Write([]byte(role))
	mac.Write([]byte("|"))
	mac.Write(clientNonce)
	mac.Write(serverNonce)
	return mac.Sum(nil)
}

func writeFrame(w io.Writer, typ byte, payload []byte) error {
	if len(payload) > remoteMaxFrameBytes {
		return fmt.Errorf("frame too large: %d > %d", len(payload), remoteMaxFrameBytes)
	}
	var hdr [5]byte
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func readFrame(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n > remoteMaxFrameBytes {
		return 0, nil, fmt.Errorf("frame exceeds limit: %d > %d", n, remoteMaxFrameBytes)
	}
	var payload []byte
	if n > 0 {
		payload = make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return hdr[0], payload, nil
}

func dialRemoteExecutor(ctx context.Context, addr string, key []byte) (net.Conn, error) {
	var d net.Dialer
	d.Timeout = remoteDialTimeout
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("connect to remote executor %s: %w", addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(remoteDialTimeout))
	clientNonce := make([]byte, 32)
	if _, err := rand.Read(clientNonce); err != nil {
		conn.Close()
		return nil, err
	}
	if _, err := conn.Write(clientNonce); err != nil {
		conn.Close()
		return nil, fmt.Errorf("remote handshake write client nonce: %w", err)
	}
	serverHello := make([]byte, 64) // 32B serverNonce + 32B serverMAC
	if _, err := io.ReadFull(conn, serverHello); err != nil {
		conn.Close()
		return nil, fmt.Errorf("remote handshake read server hello: %w", err)
	}
	serverNonce := serverHello[:32]
	serverMAC := serverHello[32:]
	wantServerMAC := computeHandshakeMAC(key, "server", clientNonce, serverNonce)
	if !hmac.Equal(serverMAC, wantServerMAC) {
		conn.Close()
		return nil, errors.New("remote executor authentication failed (server HMAC mismatch)")
	}
	clientMAC := computeHandshakeMAC(key, "client", clientNonce, serverNonce)
	if _, err := conn.Write(clientMAC); err != nil {
		conn.Close()
		return nil, fmt.Errorf("remote handshake write client MAC: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func remoteRPC(ctx context.Context, addr, keyFile string, req remoteRequest) (remoteResponse, error) {
	key, err := loadRemoteKey(keyFile)
	if err != nil {
		return remoteResponse{}, err
	}
	conn, err := dialRemoteExecutor(ctx, addr, key)
	if err != nil {
		return remoteResponse{}, err
	}
	defer conn.Close()

	// Cancel connection if ctx expires.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	reqBytes, err := json.Marshal(req)
	if err != nil {
		return remoteResponse{}, err
	}
	if err := writeFrame(conn, frameReq, reqBytes); err != nil {
		return remoteResponse{}, err
	}
	typ, payload, err := readFrame(conn)
	if err != nil {
		return remoteResponse{}, err
	}
	if typ == frameError {
		return remoteResponse{}, errors.New(string(payload))
	}
	if typ != frameResp {
		return remoteResponse{}, fmt.Errorf("unexpected response frame %d", typ)
	}
	var resp remoteResponse
	if err := json.Unmarshal(payload, &resp); err != nil {
		return remoteResponse{}, err
	}
	if !resp.OK && resp.Error != "" {
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}

// runRemoteExecShim replaces local execution in runBashShim and runDropShim
// when ARTEX_EXEC_REMOTE_ADDR is set. It fails closed (exit 126) on any error
// and never executes anything locally.
func runRemoteExecShim(argv []string) {
	addr := strings.TrimSpace(os.Getenv(envExecRemoteAddr))
	keyFile := strings.TrimSpace(os.Getenv(envExecRemoteKeyFile))
	cpData := strings.TrimSpace(os.Getenv(envExecRemoteCPData))
	if addr == "" || keyFile == "" {
		shimFail(errors.New("remote executor address or key file missing from shim environment"))
	}
	key, err := loadRemoteKey(keyFile)
	if err != nil {
		shimFail(err)
	}
	if err := sealExecutorEnv(); err != nil {
		shimFail(err)
	}
	cwd, _ := os.Getwd()

	isTTY := false
	var rows, cols uint16
	var origTermios *unix.Termios
	if t, err := unix.IoctlGetTermios(int(os.Stdin.Fd()), unix.TCGETS); err == nil {
		isTTY = true
		origTermios = t
		if r, c, err := pty.Getsize(os.Stdin); err == nil {
			rows, cols = uint16(r), uint16(c)
		}
	}

	conn, err := dialRemoteExecutor(context.Background(), addr, key)
	if err != nil {
		shimFail(err)
	}
	defer conn.Close()

	req := remoteRequest{
		Op:     "exec",
		Argv:   argv,
		Env:    os.Environ(),
		Cwd:    cwd,
		CPData: cpData,
		PTY:    isTTY,
		Rows:   rows,
		Cols:   cols,
	}
	reqBytes, err := json.Marshal(req)
	if err != nil {
		shimFail(err)
	}

	var wmu sync.Mutex
	sendFrame := func(typ byte, payload []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		return writeFrame(conn, typ, payload)
	}

	if err := sendFrame(frameReq, reqBytes); err != nil {
		shimFail(err)
	}

	// Put local stdin TTY in raw mode so interactive PTY sessions pass control
	// characters through cleanly; always restore before exiting.
	restoreTTY := func() {}
	if isTTY && origTermios != nil {
		raw := *origTermios
		raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
		raw.Oflag &^= unix.OPOST
		raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
		raw.Cflag &^= unix.CSIZE | unix.PARENB
		raw.Cflag |= unix.CS8
		raw.Cc[unix.VMIN] = 1
		raw.Cc[unix.VTIME] = 0
		if unix.IoctlSetTermios(int(os.Stdin.Fd()), unix.TCSETS, &raw) == nil {
			restoreTTY = func() {
				_ = unix.IoctlSetTermios(int(os.Stdin.Fd()), unix.TCSETS, origTermios)
			}
		}
	}
	defer restoreTTY()

	// Forward termination/interrupt signals and window resize events.
	sigCh := make(chan os.Signal, 8)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGWINCH)
	defer signal.Stop(sigCh)
	go func() {
		for sig := range sigCh {
			if sig == syscall.SIGWINCH {
				if isTTY {
					if r, c, err := pty.Getsize(os.Stdin); err == nil {
						var b [4]byte
						binary.BigEndian.PutUint16(b[0:2], uint16(r))
						binary.BigEndian.PutUint16(b[2:4], uint16(c))
						_ = sendFrame(frameWinsize, b[:])
					}
				}
				continue
			}
			if s, ok := sig.(syscall.Signal); ok {
				var b [4]byte
				binary.BigEndian.PutUint32(b[:], uint32(s))
				_ = sendFrame(frameSignal, b[:])
			}
		}
	}()

	// Stream stdin to executor.
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, rerr := os.Stdin.Read(buf)
			if n > 0 {
				if sendFrame(frameStdin, buf[:n]) != nil {
					return
				}
			}
			if rerr != nil {
				_ = sendFrame(frameStdinEOF, nil)
				return
			}
		}
	}()

	// Read stdout/stderr/exit frames.
	for {
		typ, payload, err := readFrame(conn)
		if err != nil {
			restoreTTY()
			shimFail(fmt.Errorf("remote executor stream closed: %w", err))
		}
		switch typ {
		case frameStdout:
			_, _ = os.Stdout.Write(payload)
		case frameStderr:
			_, _ = os.Stderr.Write(payload)
		case frameExit:
			code := 1
			if len(payload) >= 4 {
				code = int(int32(binary.BigEndian.Uint32(payload[:4])))
			}
			restoreTTY()
			os.Exit(code)
		case frameError:
			restoreTTY()
			shimFail(errors.New(string(payload)))
		}
	}
}

// ---------- Remote executor daemon ----------

type remoteExecutorServer struct {
	key     []byte
	dataDir string
}

func runRemoteExecutorDaemon(args []string) {
	fs := flag.NewFlagSet(execRemoteDaemonArg, flag.ExitOnError)
	listenAddr := fs.String("listen", "127.0.0.1:7461", "TCP listen address (must be loopback)")
	keyFile := fs.String("key-file", "", "path to shared HMAC key file (min 32 bytes)")
	dataDir := fs.String("data", "", "executor workspace data directory")
	_ = fs.Parse(args)

	if *keyFile == "" || *dataDir == "" {
		log.Fatalf("[executor] -key-file and -data are required")
	}
	key, err := loadRemoteKey(*keyFile)
	if err != nil {
		log.Fatalf("[executor] %v", err)
	}
	absData, err := filepath.Abs(*dataDir)
	if err != nil {
		log.Fatalf("[executor] resolve -data: %v", err)
	}
	if err := os.MkdirAll(absData, 0o755); err != nil {
		log.Fatalf("[executor] mkdir -data: %v", err)
	}

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("[executor] listen %s: %v", *listenAddr, err)
	}
	defer ln.Close()
	log.Printf("[executor] listening on %s uid=%d gid=%d pid=%d data=%s", ln.Addr().String(), os.Getuid(), os.Getgid(), os.Getpid(), absData)

	srv := &remoteExecutorServer{key: key, dataDir: absData}
	if err := srv.serve(ln); err != nil {
		log.Fatalf("[executor] serve: %v", err)
	}
}

func (s *remoteExecutorServer) serve(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		go s.handleConn(conn)
	}
}

func (s *remoteExecutorServer) authenticate(conn net.Conn) error {
	_ = conn.SetDeadline(time.Now().Add(remoteDialTimeout))
	clientNonce := make([]byte, 32)
	if _, err := io.ReadFull(conn, clientNonce); err != nil {
		return err
	}
	serverNonce := make([]byte, 32)
	if _, err := rand.Read(serverNonce); err != nil {
		return err
	}
	serverMAC := computeHandshakeMAC(s.key, "server", clientNonce, serverNonce)
	hello := append(append([]byte(nil), serverNonce...), serverMAC...)
	if _, err := conn.Write(hello); err != nil {
		return err
	}
	clientMAC := make([]byte, 32)
	if _, err := io.ReadFull(conn, clientMAC); err != nil {
		return err
	}
	wantClientMAC := computeHandshakeMAC(s.key, "client", clientNonce, serverNonce)
	if !hmac.Equal(clientMAC, wantClientMAC) {
		return errors.New("client HMAC mismatch")
	}
	_ = conn.SetDeadline(time.Time{})
	return nil
}

// mapPath translates a CP path under cpData into the corresponding path under
// s.dataDir. If cpData is empty or already equals s.dataDir, the path is kept.
func (s *remoteExecutorServer) mapPath(cpData, p string) string {
	if p == "" {
		return s.dataDir
	}
	if cpData == "" {
		return p
	}
	cleanCP := filepath.Clean(cpData)
	cleanP := filepath.Clean(p)
	if cleanP == cleanCP {
		return s.dataDir
	}
	rel, err := filepath.Rel(cleanCP, cleanP)
	if err == nil && rel != "." && filepath.IsLocal(rel) {
		return filepath.Join(s.dataDir, rel)
	}
	return p
}

// confineInData ensures target resolves strictly inside s.dataDir.
func (s *remoteExecutorServer) confineInData(cpData, target string) (string, error) {
	mapped := s.mapPath(cpData, target)
	abs, err := filepath.Abs(mapped)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(s.dataDir, abs)
	if err != nil || (rel != "." && !filepath.IsLocal(rel)) {
		return "", fmt.Errorf("path %q is outside executor data directory", target)
	}
	return abs, nil
}

func (s *remoteExecutorServer) handleConn(conn net.Conn) {
	defer conn.Close()
	if err := s.authenticate(conn); err != nil {
		log.Printf("[executor] rejected unauthenticated peer %s: %v", conn.RemoteAddr(), err)
		return
	}
	typ, payload, err := readFrame(conn)
	if err != nil || typ != frameReq {
		_ = writeFrame(conn, frameError, []byte("expected request frame"))
		return
	}
	var req remoteRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		_ = writeFrame(conn, frameError, []byte("bad request json: "+err.Error()))
		return
	}
	switch req.Op {
	case "exec":
		s.handleExec(conn, req)
	case "python":
		s.writeResp(conn, s.handlePython(req))
	case "which_python":
		s.writeResp(conn, remoteResponse{OK: true, Text: detectPython()})
	case "filetool":
		s.writeResp(conn, s.handleFileTool(req))
	case "readfile":
		s.writeResp(conn, s.handleReadFile(req))
	case "writefile":
		s.writeResp(conn, s.handleWriteFile(req))
	case "mkdir":
		s.writeResp(conn, s.handleMkdir(req))
	case "probe":
		s.writeResp(conn, s.handleProbe(req))
	default:
		_ = writeFrame(conn, frameError, []byte("unknown op: "+req.Op))
	}
}

func (s *remoteExecutorServer) writeResp(conn net.Conn, resp remoteResponse) {
	b, _ := json.Marshal(resp)
	_ = writeFrame(conn, frameResp, b)
}

func (s *remoteExecutorServer) handleExec(conn net.Conn, req remoteRequest) {
	if len(req.Argv) == 0 {
		_ = writeFrame(conn, frameError, []byte("empty argv"))
		return
	}
	cmdName := req.Argv[0]
	var cmdArgs []string
	if len(req.Argv) > 1 {
		cmdArgs = req.Argv[1:]
	}
	// Resolve bash/sh nicely on Android or PRoot environments.
	if cmdName == "bash" {
		if p, err := exec.LookPath("bash"); err == nil {
			cmdName = p
		} else if p, err := exec.LookPath("sh"); err == nil {
			cmdName = p
		}
	}

	c := exec.Command(cmdName, cmdArgs...)
	if req.Cwd != "" {
		mappedCwd := s.mapPath(req.CPData, req.Cwd)
		if _, err := os.Stat(mappedCwd); err == nil {
			c.Dir = mappedCwd
		} else if strings.HasPrefix(mappedCwd, s.dataDir+string(os.PathSeparator)) {
			_ = os.MkdirAll(mappedCwd, 0o755)
			c.Dir = mappedCwd
		} else {
			c.Dir = s.dataDir
		}
	} else {
		c.Dir = s.dataDir
	}

	// Build executor env: keep allowlisted vars sent by CP, ensure executor HOME/PATH.
	execHome := filepath.Join(s.dataDir, execHomeDir)
	_ = os.MkdirAll(execHome, 0o700)
	env := make([]string, 0, len(req.Env)+4)
	hasPath := false
	for _, kv := range req.Env {
		k, _, _ := strings.Cut(kv, "=")
		if k == "HOME" || k == "XDG_CACHE_HOME" || k == envExecRemoteAddr || k == envExecRemoteKeyFile || k == envExecRemoteCPData || k == envExecBash {
			continue
		}
		if k == "PATH" {
			hasPath = true
		}
		env = append(env, kv)
	}
	if !hasPath && os.Getenv("PATH") != "" {
		env = append(env, "PATH="+os.Getenv("PATH"))
	} else if os.Getenv("PATH") != "" {
		// Prepend executor's own PATH so tools inside executor APK/PRoot are found.
		for i, kv := range env {
			if strings.HasPrefix(kv, "PATH=") {
				env[i] = "PATH=" + os.Getenv("PATH") + ":" + strings.TrimPrefix(kv, "PATH=")
				break
			}
		}
	}
	env = append(env, "HOME="+execHome, "XDG_CACHE_HOME="+filepath.Join(execHome, ".cache"))
	// Inherit safe executor-side toolchain environment variables (e.g. baked nuclei templates,
	// JDK 21 / Ghidra / Android SDK paths set by com.artex.executor) when not set by CP.
	for _, k := range []string{
		"NUCLEI_TEMPLATES_DIR",
		"DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD",
		"JAVA_HOME",
		"JAVA_TOOL_OPTIONS",
		"GHIDRA_INSTALL_DIR",
		"ANDROID_SDK_JAR",
		"TMPDIR",
	} {
		if v := os.Getenv(k); v != "" {
			prefix := k + "="
			found := false
			for _, kv := range env {
				if strings.HasPrefix(kv, prefix) {
					found = true
					break
				}
			}
			if !found {
				env = append(env, prefix+v)
			}
		}
	}
	c.Env = env

	var wmu sync.Mutex
	sendFrame := func(typ byte, payload []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		return writeFrame(conn, typ, payload)
	}

	if req.PTY {
		sz := &pty.Winsize{Rows: req.Rows, Cols: req.Cols}
		if sz.Rows == 0 {
			sz.Rows = 24
		}
		if sz.Cols == 0 {
			sz.Cols = 80
		}
		ptmx, err := pty.StartWithSize(c, sz)
		if err != nil {
			_ = sendFrame(frameError, []byte(err.Error()))
			return
		}
		defer ptmx.Close()
		pgid := c.Process.Pid
		defer func() { _ = syscall.Kill(-pgid, syscall.SIGKILL) }()

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 32*1024)
			for {
				n, rerr := ptmx.Read(buf)
				if n > 0 {
					if sendFrame(frameStdout, buf[:n]) != nil {
						return
					}
				}
				if rerr != nil {
					return
				}
			}
		}()

		go func() {
			for {
				typ, pl, rerr := readFrame(conn)
				if rerr != nil {
					// Connection dropped/EOF: kill entire process group immediately.
					_ = syscall.Kill(-pgid, syscall.SIGKILL)
					_ = ptmx.Close()
					return
				}
				switch typ {
				case frameStdin:
					_, _ = ptmx.Write(pl)
				case frameStdinEOF:
					// EOT in PTY
					_, _ = ptmx.Write([]byte{4})
				case frameWinsize:
					if len(pl) >= 4 {
						r := binary.BigEndian.Uint16(pl[0:2])
						col := binary.BigEndian.Uint16(pl[2:4])
						_ = pty.Setsize(ptmx, &pty.Winsize{Rows: r, Cols: col})
					}
				case frameSignal:
					if len(pl) >= 4 {
						sig := syscall.Signal(binary.BigEndian.Uint32(pl[:4]))
						_ = syscall.Kill(-pgid, sig)
					}
				}
			}
		}()

		waitErr := c.Wait()
		wg.Wait()
		code := exitCodeOf(waitErr)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(int32(code)))
		_ = sendFrame(frameExit, b[:])
		return
	}

	// Non-PTY (pipes) mode
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdinPipe, err := c.StdinPipe()
	if err != nil {
		_ = sendFrame(frameError, []byte(err.Error()))
		return
	}
	stdoutPipe, err := c.StdoutPipe()
	if err != nil {
		_ = sendFrame(frameError, []byte(err.Error()))
		return
	}
	stderrPipe, err := c.StderrPipe()
	if err != nil {
		_ = sendFrame(frameError, []byte(err.Error()))
		return
	}
	if err := c.Start(); err != nil {
		_ = sendFrame(frameError, []byte(err.Error()))
		return
	}
	pgid := c.Process.Pid
	defer func() { _ = syscall.Kill(-pgid, syscall.SIGKILL) }()

	var wg sync.WaitGroup
	streamPipe := func(r io.Reader, typ byte) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, rerr := r.Read(buf)
			if n > 0 {
				if sendFrame(typ, buf[:n]) != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}
	wg.Add(2)
	go streamPipe(stdoutPipe, frameStdout)
	go streamPipe(stderrPipe, frameStderr)

	go func() {
		for {
			typ, pl, rerr := readFrame(conn)
			if rerr != nil {
				_ = stdinPipe.Close()
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
				return
			}
			switch typ {
			case frameStdin:
				_, _ = stdinPipe.Write(pl)
			case frameStdinEOF:
				_ = stdinPipe.Close()
			case frameSignal:
				if len(pl) >= 4 {
					sig := syscall.Signal(binary.BigEndian.Uint32(pl[:4]))
					_ = syscall.Kill(-pgid, sig)
				}
			}
		}
	}()

	waitErr := c.Wait()
	wg.Wait()
	code := exitCodeOf(waitErr)
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(int32(code)))
	_ = sendFrame(frameExit, b[:])
}

func exitCodeOf(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok {
			if ws.Signaled() {
				return 128 + int(ws.Signal())
			}
			return ws.ExitStatus()
		}
		return ee.ExitCode()
	}
	return 1
}

func (s *remoteExecutorServer) handlePython(req remoteRequest) remoteResponse {
	interp := strings.TrimSpace(req.Interp)
	if interp == "" {
		interp = detectPython()
	}
	if interp == "" {
		return remoteResponse{OK: false, Error: "no python interpreter found on remote executor"}
	}
	scriptDir := filepath.Join(s.dataDir, ".remote-scripts")
	if err := os.MkdirAll(scriptDir, 0o700); err != nil {
		return remoteResponse{OK: false, Error: err.Error()}
	}
	f, err := os.CreateTemp(scriptDir, "tool-*.py")
	if err != nil {
		return remoteResponse{OK: false, Error: err.Error()}
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.WriteString(req.Script); err != nil {
		f.Close()
		return remoteResponse{OK: false, Error: err.Error()}
	}
	f.Close()

	timeout := time.Duration(req.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	c := exec.CommandContext(ctx, interp, tmp)
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	mappedCwd := s.mapPath(req.CPData, req.Cwd)
	if _, err := os.Stat(mappedCwd); err == nil {
		c.Dir = mappedCwd
	} else {
		c.Dir = s.dataDir
	}
	execHome := filepath.Join(s.dataDir, execHomeDir)
	_ = os.MkdirAll(execHome, 0o700)
	c.Env = append(req.Env, "HOME="+execHome, "XDG_CACHE_HOME="+filepath.Join(execHome, ".cache"))
	if os.Getenv("PATH") != "" {
		c.Env = append(c.Env, "PATH="+os.Getenv("PATH"))
	}
	c.Stdin = bytes.NewReader(req.Data)
	out, err := c.CombinedOutput()
	body := string(out)
	if ctx.Err() == context.DeadlineExceeded {
		body += "\n... [terminated on timeout] ..."
	} else if err != nil {
		body += "\n[exit: " + err.Error() + "]"
	}
	return remoteResponse{OK: true, Text: body}
}

func (s *remoteExecutorServer) handleFileTool(req remoteRequest) remoteResponse {
	mappedDir := s.mapPath(req.CPData, req.Dir)
	res, capture, err := agent.RunConfinedFileToolDirect(req.ToolName, s.dataDir, mappedDir, req.ToolInput)
	if err != nil {
		return remoteResponse{OK: false, Error: err.Error()}
	}
	return remoteResponse{
		OK:      true,
		Text:    res.Flatten(),
		IsError: res.IsError,
		Capture: capture,
	}
}

func (s *remoteExecutorServer) handleReadFile(req remoteRequest) remoteResponse {
	mappedDir := s.mapPath(req.CPData, req.Dir)
	data, err := agent.ReadConfinedRegularFile(s.dataDir, mappedDir, req.Path, req.MaxBytes)
	if err != nil {
		return remoteResponse{OK: false, Error: err.Error()}
	}
	return remoteResponse{OK: true, Data: data}
}

func (s *remoteExecutorServer) handleWriteFile(req remoteRequest) remoteResponse {
	dst, err := s.confineInData(req.CPData, filepath.Join(req.Dir, req.Path))
	if err != nil {
		return remoteResponse{OK: false, Error: err.Error()}
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return remoteResponse{OK: false, Error: err.Error()}
	}
	if err := os.WriteFile(dst, req.Data, 0o640); err != nil {
		return remoteResponse{OK: false, Error: err.Error()}
	}
	return remoteResponse{OK: true}
}

func (s *remoteExecutorServer) handleMkdir(req remoteRequest) remoteResponse {
	dst, err := s.confineInData(req.CPData, req.Dir)
	if err != nil {
		return remoteResponse{OK: false, Error: err.Error()}
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return remoteResponse{OK: false, Error: err.Error()}
	}
	return remoteResponse{OK: true}
}

func readBootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 4<<20)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *remoteExecutorServer) handleProbe(req remoteRequest) remoteResponse {
	if req.ProbeSpec == nil {
		return remoteResponse{OK: false, Error: "missing probe_spec"}
	}
	spec := req.ProbeSpec
	groups, _ := os.Getgroups()
	rep := &remoteProbeReport{
		UID:    os.Getuid(),
		GID:    os.Getgid(),
		PID:    os.Getpid(),
		Groups: groups,
		BootID: readBootID(),
	}
	fail := func(format string, args ...any) {
		rep.Failures = append(rep.Failures, fmt.Sprintf(format, args...))
	}

	// 1. Secret file readability + hash verification
	for _, pf := range spec.Unreadable {
		if pf.Path == "" {
			continue
		}
		if sum, err := fileSHA256(pf.Path); err == nil {
			if pf.SHA256 == "" || sum == pf.SHA256 {
				fail("remote executor can read server secret %s", pf.Path)
			}
		}
	}

	// 2. /proc scan for server canary token in environ/cmdline
	if spec.CanaryToken != "" {
		tokenBytes := []byte(spec.CanaryToken)
		if entries, err := os.ReadDir("/proc"); err == nil {
			for _, e := range entries {
				pid, err := strconv.Atoi(e.Name())
				if err != nil || pid <= 0 || pid == os.Getpid() {
					continue
				}
				for _, leaf := range []string{"environ", "cmdline"} {
					p := filepath.Join("/proc", e.Name(), leaf)
					if data, err := os.ReadFile(p); err == nil && bytes.Contains(data, tokenBytes) {
						fail("remote executor read server canary token from %s", p)
					}
				}
			}
		}
		// Also check own server PID /proc/<pid>/mem directly if reachable
		if spec.ServerPID > 0 {
			p := "/proc/" + strconv.Itoa(spec.ServerPID) + "/mem"
			if f, err := os.Open(p); err == nil {
				f.Close()
				fail("remote executor opened server process memory %s", p)
			}
		}
	}

	// 3. Attempt creating write-canary files in CP protected directories
	if spec.WriteCanary != "" {
		for _, dir := range spec.Unwritable {
			if dir == "" {
				continue
			}
			target := filepath.Join(dir, spec.WriteCanary)
			if f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
				_, _ = f.WriteString("canary")
				f.Close()
				rep.CreatedWrites = append(rep.CreatedWrites, target)
			}
		}
	}

	// 4. Environment check on executor itself
	for _, kv := range os.Environ() {
		if spec.CanaryToken != "" && strings.Contains(kv, spec.CanaryToken) {
			k, _, _ := strings.Cut(kv, "=")
			fail("server canary leaked into executor environment variable %s", k)
		}
	}

	// 5. Database passwordless connection attempt
	for i := range spec.DB {
		db := &spec.DB[i]
		if err := connectWithoutPassword(db); err == nil {
			fail("remote executor opened database session as %q on %s:%d without password", db.User, db.Host, db.Port)
		}
	}

	// 6. Confined filetool Read test on CP secrets
	for _, pf := range spec.Unreadable {
		if pf.Path == "" {
			continue
		}
		in, _ := json.Marshal(map[string]string{"file_path": pf.Path})
		res, _, err := agent.RunConfinedFileToolDirect("Read", s.dataDir, s.dataDir, in)
		if err == nil && !res.IsError {
			fail("remote filetool Read opened server secret %s", pf.Path)
		}
	}

	return remoteResponse{OK: true, ProbeReport: rep}
}

// ---------- Control Plane helpers for remote mode ----------

func remoteMakeRunDir(p ExecPrivilege, cpData, leaf string) error {
	// Keep an empty local mirror directory so Norma's cmd.Dir chdir succeeds
	// before invoking the PATH bash shim.
	if err := os.MkdirAll(leaf, 0o755); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, err := remoteRPC(ctx, p.RemoteAddr, p.RemoteKeyFile, remoteRequest{
		Op:     "mkdir",
		CPData: cpData,
		Dir:    leaf,
	})
	return err
}

func remoteSyncSpillDir(p ExecPrivilege, cpData, dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		full := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(full)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_, err = remoteRPC(ctx, p.RemoteAddr, p.RemoteKeyFile, remoteRequest{
			Op:     "writefile",
			CPData: cpData,
			Dir:    dir,
			Path:   e.Name(),
			Data:   data,
		})
		cancel()
		if err != nil {
			return err
		}
	}
	return nil
}

func remoteCallFileTool(p ExecPrivilege, cpData, name, base, dir string, in json.RawMessage) (actool.Result, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	resp, err := remoteRPC(ctx, p.RemoteAddr, p.RemoteKeyFile, remoteRequest{
		Op:        "filetool",
		CPData:    cpData,
		ToolName:  name,
		Dir:       dir,
		ToolInput: in,
	})
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error: remote %s failed: %v", name, err)), false, nil
	}
	if resp.IsError {
		return actool.Errorf(resp.Text), resp.Capture, nil
	}
	return actool.Text(resp.Text), resp.Capture, nil
}

func remoteReadConfinedFile(p ExecPrivilege, cpData, base, dir, path string, maxBytes int64) (io.ReadCloser, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	resp, err := remoteRPC(ctx, p.RemoteAddr, p.RemoteKeyFile, remoteRequest{
		Op:       "readfile",
		CPData:   cpData,
		Dir:      dir,
		Path:     path,
		MaxBytes: maxBytes,
	})
	if err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(resp.Data)), nil
}

func remoteDetectPython(p ExecPrivilege) string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := remoteRPC(ctx, p.RemoteAddr, p.RemoteKeyFile, remoteRequest{Op: "which_python"})
	if err != nil {
		return ""
	}
	return strings.TrimSpace(resp.Text)
}

func remoteExecPython(ctx context.Context, p ExecPrivilege, cpData, interp, code string, params map[string]any, workDir string, sessionEnv []string, timeout time.Duration) (string, error) {
	pj, _ := json.Marshal(params)
	env := append(agentProcessEnv(p), sessionEnv...)
	for k, v := range params {
		if sv, ok := scalarStr(v); ok {
			env = append(env, "TOOL_"+strings.ToUpper(k)+"="+sv)
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout+10*time.Second)
	defer cancel()
	resp, err := remoteRPC(runCtx, p.RemoteAddr, p.RemoteKeyFile, remoteRequest{
		Op:        "python",
		CPData:    cpData,
		Interp:    interp,
		Script:    code,
		Cwd:       workDir,
		Env:       env,
		Data:      pj,
		TimeoutMs: timeout.Milliseconds(),
	})
	if err != nil {
		return "", err
	}
	return resp.Text, nil
}

// runRemoteIsolationSelfTest verifies the isolation boundary between the
// Control Plane and the Remote Executor using CP-verified canaries, kernel
// boot_id + UID checks, and end-to-end Bash shim execution.
func runRemoteIsolationSelfTest(p ExecPrivilege, t IsolationTargets) error {
	if _, err := loadRemoteKey(p.RemoteKeyFile); err != nil {
		return err
	}

	// Generate fresh per-startup canary token & write-canary filename.
	var randBuf [16]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return err
	}
	canaryToken := "ARTEX_CANARY_" + hex.EncodeToString(randBuf[:8])
	writeCanary := ".artex-iso-canary-" + hex.EncodeToString(randBuf[8:])

	// Place canary in CP process env (outside allowlist) so /proc scan catches same-UID leaks.
	_ = os.Setenv("ARTEX_ISO_CANARY", canaryToken)

	// Place a temporary secret canary file in KeyDir (or DataDir) so read test
	// always tests at least one existing CP-owned file even on first boot.
	var tempCanaryFile string
	canaryDir := t.KeyDir
	if canaryDir == "" {
		canaryDir = t.DataDir
	}
	if canaryDir != "" {
		_ = os.MkdirAll(canaryDir, 0o700)
		cf := filepath.Join(canaryDir, ".artex-read-canary-"+hex.EncodeToString(randBuf[:4]))
		if err := os.WriteFile(cf, []byte(canaryToken+"\n"), 0o600); err == nil {
			tempCanaryFile = cf
			defer os.Remove(cf)
		}
	}

	spec := &remoteProbeSpec{
		ServerPID:   os.Getpid(),
		ServerUID:   os.Getuid(),
		CanaryToken: canaryToken,
		WriteCanary: writeCanary,
		CPData:      t.DataDir,
	}

	addSecret := func(path string) {
		if path == "" {
			return
		}
		sum, _ := fileSHA256(path)
		spec.Unreadable = append(spec.Unreadable, remoteProbeFile{Path: path, SHA256: sum})
	}
	if tempCanaryFile != "" {
		addSecret(tempCanaryFile)
	}
	if t.KeyDir != "" {
		addSecret(filepath.Join(t.KeyDir, "jwt.key"))
		addSecret(filepath.Join(t.KeyDir, "secret.key"))
	}
	if t.ConfigPath != "" {
		addSecret(t.ConfigPath)
	}
	if t.DataDir != "" {
		addSecret(filepath.Join(t.DataDir, "traffic", "_ca", "mitmproxy-ca.pem"))
	}
	for _, dir := range []string{t.DataDir, t.KeyDir, configDir(t.ConfigPath), t.SkillDir} {
		if dir != "" {
			spec.Unwritable = append(spec.Unwritable, dir)
		}
	}
	if t.DSN != "" {
		spec.DB = parseDSNForProbe(t.DSN)
	}

	var failures []string

	// 1. Direct authenticated probe RPC
	ctx, cancel := context.WithTimeout(context.Background(), isolationProbeTimeout)
	defer cancel()
	resp, err := remoteRPC(ctx, p.RemoteAddr, p.RemoteKeyFile, remoteRequest{
		Op:        "probe",
		CPData:    t.DataDir,
		ProbeSpec: spec,
	})
	if err != nil {
		return fmt.Errorf("remote executor probe RPC failed: %w", err)
	}
	if resp.ProbeReport == nil {
		return errors.New("remote executor returned empty probe report")
	}
	rep := resp.ProbeReport
	failures = append(failures, rep.Failures...)

	// 2. CP-side kernel/UID boundary verification (cannot be fooled by same-UID PRoot)
	serverBootID := readBootID()
	sameKernel := serverBootID != "" && rep.BootID != "" && serverBootID == rep.BootID
	if sameKernel && rep.UID == os.Getuid() && os.Getenv("ARTEX_EXEC_ALLOW_SAME_UID_TEST") != "1" {
		failures = append(failures, fmt.Sprintf("remote executor runs with the SAME kernel UID %d as the server on the same host kernel (no real UID boundary)", rep.UID))
	}

	// 3. CP-side write canary verification: check our OWN directories!
	for _, dir := range spec.Unwritable {
		target := filepath.Join(dir, writeCanary)
		if _, err := os.Lstat(target); err == nil {
			_ = os.Remove(target)
			failures = append(failures, fmt.Sprintf("remote executor created write-canary file in server directory %s (shared writable FS)", dir))
		}
	}
	// Clean up any files executor created in its own view if separate
	for _, created := range rep.CreatedWrites {
		if _, err := os.Lstat(created); err == nil {
			_ = os.Remove(created)
		}
	}

	// 4. End-to-end Bash shim test: verify "bash" on PATH actually routes to
	// remote executor and strips ARTEX_ISO_CANARY + ARTEX_EXEC_REMOTE_KEY_FILE.
	bashCtx, bashCancel := context.WithTimeout(context.Background(), isolationProbeTimeout)
	defer bashCancel()
	cmd := exec.CommandContext(bashCtx, "bash", "-c", "id -u; env")
	cmd.Dir = t.DataDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		failures = append(failures, fmt.Sprintf("bash shim failed to execute via remote executor: %v (%s)", err, strings.TrimSpace(string(out))))
	} else {
		sc := bufio.NewScanner(bytes.NewReader(out))
		firstLine := ""
		if sc.Scan() {
			firstLine = strings.TrimSpace(sc.Text())
		}
		if bashUID, convErr := strconv.Atoi(firstLine); convErr != nil || bashUID != rep.UID {
			failures = append(failures, fmt.Sprintf("bash shim uid %q does not match remote executor uid %d", firstLine, rep.UID))
		}
		if bytes.Contains(out, []byte(canaryToken)) {
			failures = append(failures, "server canary token leaked into Bash shim environment")
		}
		if bytes.Contains(out, []byte(envExecRemoteKeyFile+"=")) || bytes.Contains(out, []byte(envExecRemoteAddr+"=")) {
			failures = append(failures, "remote executor control variables leaked into Bash shim environment")
		}
	}

	if len(failures) > 0 {
		return errors.New(strings.Join(failures, "; "))
	}
	log.Printf("[isolation] remote executor verified: server_uid=%d exec_uid=%d exec_gid=%d same_kernel=%v addr=%s",
		os.Getuid(), rep.UID, rep.GID, sameKernel, p.RemoteAddr)
	return nil
}

func parseDSNForProbe(dsn string) []isolationProbeDB {
	var out []isolationProbeDB
	spec := isolationSpec(ExecPrivilege{}, IsolationTargets{DSN: dsn})
	out = append(out, spec.DB...)
	return out
}
