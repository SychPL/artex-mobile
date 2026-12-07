package agent

import (
	"encoding/json"
	"fmt"
	"io"
	"sync/atomic"

	actool "github.com/Autumn-27/norma/tool"
)

// RemoteFileToolFunc delegates a confined file tool (Read/Write/Edit/MultiEdit/
// LS/Glob/Grep) to an isolated remote executor process. It returns the tool
// result, whether actool.Capture should bound the output on the server side,
// and any transport/tool error.
type RemoteFileToolFunc func(name, base, dir string, in json.RawMessage) (actool.Result, bool, error)

// RemoteReadFileFunc reads a regular file confined inside a run working directory
// from an isolated remote executor process (used by ingest_bbot and
// ingest_scan_output).
type RemoteReadFileFunc func(base, dir, path string, maxBytes int64) (io.ReadCloser, error)

var (
	remoteFileTool atomic.Pointer[RemoteFileToolFunc]
	remoteReadFile atomic.Pointer[RemoteReadFileFunc]
)

// SetRemoteFileTool installs or clears the remote file-tool executor hook.
func SetRemoteFileTool(fn RemoteFileToolFunc) {
	if fn == nil {
		remoteFileTool.Store(nil)
		return
	}
	remoteFileTool.Store(&fn)
}

// SetRemoteReadFile installs or clears the remote confined-file reader hook.
func SetRemoteReadFile(fn RemoteReadFileFunc) {
	if fn == nil {
		remoteReadFile.Store(nil)
		return
	}
	remoteReadFile.Store(&fn)
}

// RunConfinedFileToolDirect executes one confined file tool against base/dir
// locally in the calling process (used inside the isolated remote executor
// daemon). It applies the same os.Root confinement as confinedFileTool.Call.
func RunConfinedFileToolDirect(name, base, dir string, in json.RawMessage) (actool.Result, bool, error) {
	run, ok := confinedFileToolNames[name]
	if !ok {
		return actool.Errorf(fmt.Sprintf("Error: unknown file tool %q", name)), false, nil
	}
	w, err := openWorkRoot(base, dir)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error: %s cannot run: %v", name, err)), false, nil
	}
	defer w.Close()
	res, err := run(w, in, &actool.ToolContext{WorkingDir: dir})
	return res, w.captured, err
}

// ReadConfinedRegularFile reads a regular, non-symlink, non-hardlinked file
// confined inside base/dir up to maxBytes (used inside the isolated remote
// executor daemon for ingest_bbot and ingest_scan_output).
func ReadConfinedRegularFile(base, dir, path string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 || maxBytes > scanMaxFileBytes {
		maxBytes = scanMaxFileBytes
	}
	w, err := openWorkRoot(base, dir)
	if err != nil {
		return nil, err
	}
	defer w.Close()
	f, err := openScanOutputFromWorkRoot(w, path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}
