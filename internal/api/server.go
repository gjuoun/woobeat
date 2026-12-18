// Package api is the local control API the future NSH frontend will talk to.
//
// This round ships the transport decision plus one real endpoint (GET /healthz);
// the rest of the surface is a draft in docs/control-api.md.
package api

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"time"
)

// DefaultAddr is where `labctl serve` listens unless -addr overrides it.
const DefaultAddr Addr = "127.0.0.1:9127"

// Addr is a validated listen address. Use ParseAddr; a zero Addr is only the
// "unset" marker and must not be passed to net.Listen.
type Addr string

// ParseAddr validates s as a host:port TCP listen address and returns it as an Addr.
func ParseAddr(s string) (Addr, error) {
	if _, err := net.ResolveTCPAddr("tcp", s); err != nil {
		return "", fmt.Errorf("bad listen address %q: %w", s, err)
	}
	return Addr(s), nil
}

// String returns the address.
func (a Addr) String() string { return string(a) }

// Handler returns the control API routes.
func Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", healthz)
	mux.HandleFunc("/", notFound)
	return mux
}

// NewServer builds an http.Server for the API bound to addr.
func NewServer(addr Addr) *http.Server {
	return &http.Server{
		Addr:              addr.String(),
		Handler:           Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
}

func healthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, errorBody("method not allowed"))
		return
	}
	writeJSON(w, http.StatusOK, statusBody{Status: "ok"})
}

func notFound(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusNotFound, errorBody("unknown endpoint: "+r.URL.Path+" (see docs/control-api.md)"))
}

type statusBody struct {
	Status string `json:"status"`
}

type errorResponse struct {
	Error string `json:"error"`
}

func errorBody(msg string) errorResponse { return errorResponse{Error: msg} }

func writeJSON(w http.ResponseWriter, code int, body any) {
	b, err := json.Marshal(body)
	if err != nil {
		http.Error(w, `{"error":"encoding failed"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(append(b, '\n'))
}
