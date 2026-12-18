package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRouteLimiterWindow(t *testing.T) {
	l := &routeLimiter{hits: map[string][]time.Time{}}
	now := time.Now()
	for i := 0; i < 3; i++ {
		if !l.allow("k", 3, now) {
			t.Fatalf("requisição %d deveria passar", i+1)
		}
	}
	if l.allow("k", 3, now) {
		t.Fatal("4ª requisição no mesmo minuto deveria ser bloqueada")
	}
	if !l.allow("k", 3, now.Add(61*time.Second)) {
		t.Fatal("após a janela de 1 minuto deveria liberar")
	}
}

func TestLoginRateLimitedIgnoringForwardedFor(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	storeLimiter = &routeLimiter{hits: map[string][]time.Time{}}
	mux := server.BuildMux()
	limited := 0
	for i := 0; i < 12; i++ {
		req := httptest.NewRequest("POST", "/login", strings.NewReader(`{"username":"admin","password":"x"}`))
		req.RemoteAddr = "203.0.113.7:4000"
		req.Header.Set("X-Forwarded-For", "198.51.100."+string(rune('0'+i%10))) // trocar o cabeçalho não pode furar o limite
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited != 2 {
		t.Fatalf("esperava 2 bloqueios (limite 10/min), obteve %d", limited)
	}
}

func TestBodyLimitEnforcedAndInventoryHonest(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	storeLimiter = &routeLimiter{hits: map[string][]time.Time{}}
	mux := server.BuildMux()
	big := bytes.Repeat([]byte("a"), 2<<20)
	req := httptest.NewRequest("POST", "/login", bytes.NewReader(append([]byte(`{"username":"`), big...)))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code == http.StatusOK {
		t.Fatalf("corpo acima do limite não pode ser aceito, status=%d", w.Code)
	}

	inv := server.GetRoutesInventory()
	for _, r := range inv.Routes {
		if r.RateLimited != (r.RatePerMinute > 0) {
			t.Fatalf("%s %s declara rate_limited=%v sem configuração aplicada", r.Method, r.Path, r.RateLimited)
		}
		if r.Auth == "public" && !r.PublicByDecision {
			t.Fatalf("%s %s é pública sem decisão documentada", r.Method, r.Path)
		}
	}
}
