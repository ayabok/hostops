package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

var elfMagic = []byte{0x7f, 'E', 'L', 'F'}

func detectRunningBinary() (string, string) {
	exe, err := os.Executable()
	if err != nil {
		return "", ""
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err == nil {
		exe = resolved
	}
	f, err := os.Open(exe)
	if err != nil {
		return exe, ""
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return exe, ""
	}
	return exe, hex.EncodeToString(h.Sum(nil))
}

func validateSHA256Hex(raw string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if len(norm) != 64 {
		return "", fmt.Errorf("X-HostOps-SHA256 must be a 64-character hex SHA-256 digest")
	}
	if _, err := hex.DecodeString(norm); err != nil {
		return "", fmt.Errorf("X-HostOps-SHA256 contains invalid hex characters")
	}
	return norm, nil
}

func parseVersionOutput(out string) string {
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return ""
	}
	fields := strings.Fields(trimmed)
	if len(fields) >= 2 && fields[0] == "hostops-agent" {
		return fields[1]
	}
	return trimmed
}

func verifyStagedBinary(ctx context.Context, path string) (string, error) {
	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(checkCtx, path, "--version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("staged binary --version check failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	ver := parseVersionOutput(string(out))
	if ver == "" {
		return "", fmt.Errorf("staged binary --version returned empty output")
	}
	return ver, nil
}

func (s *AgentServer) resolveTargetExecPath() (string, error) {
	if s.execPathFn != nil {
		return s.execPathFn()
	}
	if s.execPath != "" {
		return s.execPath, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		return resolved, nil
	}
	return exe, nil
}

func (s *AgentServer) handleAgentUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	expectedSHA, err := validateSHA256Hex(r.Header.Get("X-HostOps-SHA256"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if !s.updating.CompareAndSwap(false, true) {
		http.Error(w, "agent update already in progress", http.StatusConflict)
		return
	}

	succeeded := false
	defer func() {
		if !succeeded {
			s.updating.Store(false)
		}
	}()

	execPath, err := s.resolveTargetExecPath()
	if err != nil || strings.TrimSpace(execPath) == "" {
		http.Error(w, fmt.Sprintf("resolve executable path: %v", err), http.StatusInternalServerError)
		return
	}

	targetDir := filepath.Dir(execPath)
	tmpFile, err := os.CreateTemp(targetDir, ".hostops-agent.update-*")
	if err != nil {
		http.Error(w, fmt.Sprintf("create staged binary in %s: %v", targetDir, err), http.StatusInternalServerError)
		return
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	r.Body = http.MaxBytesReader(w, r.Body, maxAgentBinaryBytes)
	hasher := sha256.New()
	mw := io.MultiWriter(tmpFile, hasher)

	buf := make([]byte, 32*1024)
	var header [4]byte
	var headerLen int
	var totalBytes int64

	for {
		n, readErr := r.Body.Read(buf)
		if n > 0 {
			if headerLen < len(header) {
				copyLen := len(header) - headerLen
				if n < copyLen {
					copyLen = n
				}
				copy(header[headerLen:], buf[:copyLen])
				headerLen += copyLen
			}
			if _, werr := mw.Write(buf[:n]); werr != nil {
				_ = tmpFile.Close()
				http.Error(w, fmt.Sprintf("write staged binary: %v", werr), http.StatusInternalServerError)
				return
			}
			totalBytes += int64(n)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			_ = tmpFile.Close()
			var maxErr *http.MaxBytesError
			if errors.As(readErr, &maxErr) {
				http.Error(w, "uploaded binary exceeds maximum allowed size", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, fmt.Sprintf("read uploaded binary: %v", readErr), http.StatusBadRequest)
			return
		}
	}

	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		http.Error(w, fmt.Sprintf("sync staged binary: %v", err), http.StatusInternalServerError)
		return
	}
	if err := tmpFile.Close(); err != nil {
		http.Error(w, fmt.Sprintf("close staged binary: %v", err), http.StatusInternalServerError)
		return
	}

	if totalBytes == 0 {
		http.Error(w, "empty binary upload", http.StatusBadRequest)
		return
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(expectedSHA)) != 1 {
		http.Error(w, fmt.Sprintf("sha256 mismatch: expected %s, got %s", expectedSHA, actualSHA), http.StatusBadRequest)
		return
	}

	if headerLen < len(elfMagic) || !bytes.Equal(header[:], elfMagic) {
		http.Error(w, "uploaded file is not a valid ELF binary", http.StatusUnprocessableEntity)
		return
	}

	if err := os.Chmod(tmpPath, 0o755); err != nil {
		http.Error(w, fmt.Sprintf("chmod staged binary: %v", err), http.StatusInternalServerError)
		return
	}

	verifyFn := verifyStagedBinary
	if s.verifyBinFn != nil {
		verifyFn = s.verifyBinFn
	}
	newVersion, err := verifyFn(r.Context(), tmpPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}

	if err := os.Rename(tmpPath, execPath); err != nil {
		http.Error(w, fmt.Sprintf("replace binary %s: %v", execPath, err), http.StatusInternalServerError)
		return
	}
	cleanupTmp = false
	succeeded = true

	log.Printf("Agent binary updated (%s -> %s, sha256=%s); scheduling restart", s.agentVersion, newVersion, actualSHA[:12])

	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "restarting",
		"previous_version": s.agentVersion,
		"new_version":      newVersion,
		"previous_sha256":  s.binarySHA256,
		"new_sha256":       actualSHA,
	})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}

	delay := s.shutdownDelay
	if delay <= 0 {
		delay = 200 * time.Millisecond
	}
	time.AfterFunc(delay, s.requestShutdown)
}
