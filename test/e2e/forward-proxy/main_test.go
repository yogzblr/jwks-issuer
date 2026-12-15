package main

import (
	"net/http/httptest"
	"testing"
)

func TestRejectsCredentialsAndPlainRequests(t *testing.T) {
	h := handler()
	r := httptest.NewRequest("CONNECT", "http://example.com:443", nil)
	r.Header.Set("Proxy-Authorization", "Basic eDp5")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 407 {
		t.Fatalf("credentials: got %d", w.Code)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.com/", nil))
	if w.Code != 405 {
		t.Fatalf("plain: got %d", w.Code)
	}
}
