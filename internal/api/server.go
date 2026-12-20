package api

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"time"
)

const DefaultAddr Addr = "127.0.0.1:9127"

type Addr string

func ParseAddr(s string) (Addr, error) {
	if _, err := net.ResolveTCPAddr("tcp", s); err != nil {
		return "", fmt.Errorf("bad listen address %q: %w", s, err)
	}
	return Addr(s), nil
}

func (a Addr) String() string { return string(a) }

func Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", healthz)
	mux.HandleFunc("/", notFound)
	return mux
}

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
