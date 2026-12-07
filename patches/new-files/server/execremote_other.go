//go:build !unix

package server

import (
	"context"
	"time"
)

func remoteDetectPython(p ExecPrivilege) string { return "" }

func remoteExecPython(ctx context.Context, p ExecPrivilege, cpData, interp, code string, params map[string]any, workDir string, sessionEnv []string, timeout time.Duration) (string, error) {
	return "", errExecUnsupported
}
