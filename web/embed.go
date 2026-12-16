package web

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed index.html diag.html assets/*
var assets embed.FS

// IndexHandler serves the embedded zero-dependency VantaProbe Web Console.
func IndexHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			http.NotFound(w, r)
			return
		}
		data, err := assets.ReadFile("index.html")
		if err != nil {
			http.Error(w, "dashboard asset missing", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(data)
	}
}

// DiagHandler serves the embedded zero-install End-User Network Self-Check page (/diag and /t/{ticket}).
func DiagHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := assets.ReadFile("diag.html")
		if err != nil {
			http.Error(w, "diag asset missing", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(data)
	}
}

// AssetsHandler serves embedded static CSS/JS files under /assets/ with zero external CDN dependencies.
func AssetsHandler() http.HandlerFunc {
	sub, err := fs.Sub(assets, "assets")
	if err != nil {
		return func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "assets unavailable", http.StatusInternalServerError)
		}
	}
	fileServer := http.StripPrefix("/assets/", http.FileServer(http.FS(sub)))
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		fileServer.ServeHTTP(w, r)
	}
}
