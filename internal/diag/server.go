package diag

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	readHeaderTimeout = 5 * time.Second
	idleTimeout       = 30 * time.Second
	shutdownTimeout   = 2 * time.Second
	socketProbeTimeout = 100 * time.Millisecond
)

// Server serves the read-only diagnostic HTTP API over a Unix domain socket.
type Server struct {
	socketPath string
	ln         net.Listener
	srv        *http.Server
	done       chan struct{}
	closeOnce  sync.Once
}

// ValidateSocketPath verifies that socketPath does not refer to an existing
// non-socket file or an actively listening Unix domain socket.
func ValidateSocketPath(socketPath string) error {
	if socketPath == "" {
		return errors.New("diagnostic socket path is empty")
	}
	cleanPath := filepath.Clean(socketPath)
	fi, err := os.Lstat(cleanPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat diagnostic socket %s: %w", cleanPath, err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("diagnostic socket path %s already exists and is not a socket", cleanPath)
	}
	if conn, derr := net.DialTimeout("unix", cleanPath, socketProbeTimeout); derr == nil {
		_ = conn.Close()
		return fmt.Errorf("diagnostic socket %s already in use", cleanPath)
	}
	return nil
}

// ListenAndServe creates the parent directory (0700), removes any stale Unix
// socket at socketPath (refusing active sockets), binds a Unix domain socket
// with mode 0600, and serves GET /v1/health, GET /v1/features, and
// GET /v1/flows until Close is called.
func ListenAndServe(socketPath string, state *State, log *slog.Logger) (*Server, error) {
	if socketPath == "" {
		return nil, errors.New("diagnostic socket path is empty")
	}
	if state == nil {
		return nil, errors.New("diagnostic state is nil")
	}
	if log == nil {
		log = slog.Default()
	}

	cleanPath := filepath.Clean(socketPath)
	dir := filepath.Dir(cleanPath)
	_, dirStatErr := os.Stat(dir)
	createdDir := errors.Is(dirStatErr, os.ErrNotExist)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create diagnostic socket directory %s: %w", dir, err)
	}
	if createdDir {
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, fmt.Errorf("chmod diagnostic socket directory %s: %w", dir, err)
		}
	}

	if fi, err := os.Lstat(cleanPath); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("diagnostic socket path %s already exists and is not a socket", cleanPath)
		}
		if conn, derr := net.DialTimeout("unix", cleanPath, socketProbeTimeout); derr == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("diagnostic socket %s already in use", cleanPath)
		}
		if err := os.Remove(cleanPath); err != nil {
			return nil, fmt.Errorf("remove stale diagnostic socket %s: %w", cleanPath, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat diagnostic socket %s: %w", cleanPath, err)
	}

	ln, err := net.Listen("unix", cleanPath)
	if err != nil {
		return nil, fmt.Errorf("listen on diagnostic socket %s: %w", cleanPath, err)
	}
	if err := os.Chmod(cleanPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(cleanPath)
		return nil, fmt.Errorf("chmod diagnostic socket %s: %w", cleanPath, err)
	}

	s := &Server{
		socketPath: cleanPath,
		ln:         ln,
		srv: &http.Server{
			Handler:           handler(state),
			ReadHeaderTimeout: readHeaderTimeout,
			IdleTimeout:       idleTimeout,
			ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		},
		done: make(chan struct{}),
	}

	go func() {
		defer close(s.done)
		if err := s.srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			log.Error("diagnostic server stopped", "socket", cleanPath, "err", err)
		}
	}()

	return s, nil
}

// SocketPath returns the cleaned Unix domain socket path the server listens on.
func (s *Server) SocketPath() string { return s.socketPath }

// Close gracefully stops the server, waits for in-flight requests, and removes
// the socket file. Close is idempotent.
func (s *Server) Close() error {
	var removeErr error
	s.closeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := s.srv.Shutdown(ctx); err != nil {
			_ = s.srv.Close()
		}
		<-s.done
		if err := os.Remove(s.socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			removeErr = err
		}
	})
	return removeErr
}

func handler(state *State) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", getJSON(func() any { return state.Health() }))
	mux.HandleFunc("/v1/features", getJSON(func() any { return state.Features() }))
	mux.HandleFunc("/v1/flows", getJSON(func() any { return state.Flows() }))
	return mux
}

func getJSON(payload func() any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		enc := json.NewEncoder(w)
		_ = enc.Encode(payload())
	}
}
