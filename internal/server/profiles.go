package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/ChengJiuSu/vantaprobe/pkg/diagnose"
)

var safeProfileNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

type profileMetadata struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Region      string `json:"region,omitempty"`
	Targets     int    `json:"targets"`
	ETag        string `json:"etag"`
}

func (s *Server) handleListProfiles(w http.ResponseWriter, r *http.Request) {
	dir := ""
	if s.cfg != nil {
		dir = strings.TrimSpace(s.cfg.ProfilesDir)
	}
	if dir == "" {
		writeJSON(w, http.StatusOK, map[string]any{"profiles": []profileMetadata{}})
		return
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "list profiles failed: " + err.Error()})
		return
	}

	out := make([]profileMetadata, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yaml" && ext != ".yml" && ext != ".json" {
			continue
		}
		fullPath := filepath.Join(dir, entry.Name())
		raw, rErr := os.ReadFile(fullPath)
		if rErr != nil {
			continue
		}
		prof, pErr := diagnose.LoadProfile(fullPath)
		if pErr != nil {
			continue
		}
		baseName := strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
		sum := sha256.Sum256(raw)
		out = append(out, profileMetadata{
			Name:        baseName,
			Description: prof.Description,
			Region:      prof.Region,
			Targets:     len(prof.Targets),
			ETag:        hex.EncodeToString(sum[:8]),
		})
	}
	slices.SortFunc(out, func(a, b profileMetadata) int {
		return strings.Compare(a.Name, b.Name)
	})
	writeJSON(w, http.StatusOK, map[string]any{"profiles": out})
}

func (s *Server) handleGetProfile(w http.ResponseWriter, r *http.Request) {
	dir := ""
	if s.cfg != nil {
		dir = strings.TrimSpace(s.cfg.ProfilesDir)
	}
	if dir == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "remote profiles are not configured on this server"})
		return
	}

	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" || !safeProfileNamePattern.MatchString(name) || strings.Contains(name, "..") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid profile name"})
		return
	}

	// Resolve exact file inside profiles_dir (never escaping dir).
	absDir, err := filepath.Abs(dir)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "invalid profiles_dir"})
		return
	}
	candidates := []string{name}
	if !strings.HasSuffix(strings.ToLower(name), ".yaml") && !strings.HasSuffix(strings.ToLower(name), ".yml") && !strings.HasSuffix(strings.ToLower(name), ".json") {
		candidates = []string{name + ".yaml", name + ".yml", name + ".json"}
	}

	var foundPath string
	for _, cand := range candidates {
		p := filepath.Join(absDir, cand)
		rel, rErr := filepath.Rel(absDir, p)
		if rErr != nil || strings.HasPrefix(rel, "..") {
			continue
		}
		if st, sErr := os.Stat(p); sErr == nil && !st.IsDir() {
			foundPath = p
			break
		}
	}
	if foundPath == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "profile not found"})
		return
	}

	raw, err := os.ReadFile(foundPath)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "read profile failed"})
		return
	}
	prof, err := diagnose.LoadProfile(foundPath)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "invalid profile definition: " + err.Error()})
		return
	}

	sum := sha256.Sum256(raw)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "public, max-age=60")
	if strings.TrimSpace(r.Header.Get("If-None-Match")) == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	if strings.EqualFold(r.URL.Query().Get("format"), "yaml") {
		w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
		return
	}
	writeJSON(w, http.StatusOK, prof)
}
