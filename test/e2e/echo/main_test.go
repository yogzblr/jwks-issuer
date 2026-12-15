package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEchoReturnsRequest(t *testing.T) {
	r := httptest.NewRequest("POST", "/orders?x=1", strings.NewReader("hello"))
	w := httptest.NewRecorder()
	handler("h1").ServeHTTP(w, r)
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["marker"] != marker || got["method"] != "POST" || got["path"] != "/orders" || got["body"] != "hello" || got["host"] != "h1" {
		t.Fatalf("unexpected: %v", got)
	}
}
