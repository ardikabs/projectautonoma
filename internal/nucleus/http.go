package nucleus

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// NewHTTPHandler serves the JSON API and the metrics:
//
//	GET /v1/workloads?namespace=&pod=   workloads with their endpoints and signals
//	GET /v1/nodes                       one entry per receptord
//	GET /metrics                        Prometheus metrics read from reg
//	GET /healthz                        "ok"
//
// It registers the store's metrics in reg, so each registry takes one handler.
func NewHTTPHandler(store *Store, reg *prometheus.Registry) http.Handler {
	reg.MustRegister(newCollector(store))

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	})
	mux.HandleFunc("GET /v1/workloads", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		writeJSON(w, store.Workloads(WorkloadFilter{Namespace: q.Get("namespace"), Pod: q.Get("pod")}))
	})
	mux.HandleFunc("GET /v1/nodes", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, store.Nodes())
	})
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	return mux
}

// writeJSON marshals v before writing, so a failure still gets a 500.
func writeJSON(w http.ResponseWriter, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(append(body, '\n'))
}
