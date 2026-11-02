package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestTokenValidation(t *testing.T) {
	secret := []byte(strings.Repeat("k", 40))
	now := time.Now().UTC()

	claims := jwtClaims{
		Subject:   "student",
		Issuer:    "auth-proxy",
		Audience:  "legacy-service",
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(15 * time.Minute).Unix(),
	}

	token, err := createJWT(claims, secret)
	if err != nil {
		t.Fatal(err)
	}

	if result, err := verifyJWT(token, secret, now); err != nil || result.Subject != "student" {
		t.Fatalf("expected valid token: %v", err)
	}

	if _, err := verifyJWT(token, []byte(strings.Repeat("x", 40)), now); err == nil {
		t.Fatal("token accepted with wrong key")
	}

	if _, err := verifyJWT(token, secret, now.Add(16*time.Minute)); err == nil {
		t.Fatal("expired token accepted")
	}

	sections := strings.Split(token, ".")
	sections[1] = "e30"

	if _, err := verifyJWT(strings.Join(sections, "."), secret, now); err == nil {
		t.Fatal("modified token accepted")
	}
}

func TestLoginAndProtectedProxy(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response := map[string]string{
			"path":          r.URL.RequestURI(),
			"user":          r.Header.Get("X-Authenticated-User"),
			"authorization": r.Header.Get("Authorization"),
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(response)
	}))
	defer backend.Close()

	target, _ := url.Parse(backend.URL)

	app := &app{
		secret:   []byte(strings.Repeat("s", 40)),
		username: "student",
		password: "example-long-password",
		backend:  target,
	}

	server := httptest.NewServer(app.routes())
	defer server.Close()

	resp, err := http.Get(server.URL + "/get")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("without token: got %d", resp.StatusCode)
	}

	wrong, err := http.Post(
		server.URL+"/auth/login",
		"application/json",
		strings.NewReader(`{"username":"student","password":"wrong"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	wrong.Body.Close()

	if wrong.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong login: got %d", wrong.StatusCode)
	}

	login, err := http.Post(
		server.URL+"/auth/login",
		"application/json",
		strings.NewReader(`{"username":"student","password":"example-long-password"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer login.Body.Close()

	if login.StatusCode != http.StatusOK {
		t.Fatalf("login: got %d", login.StatusCode)
	}

	var tokens struct {
		AccessToken string `json:"access_token"`
	}

	if err := json.NewDecoder(login.Body).Decode(&tokens); err != nil {
		t.Fatal(err)
	}

	if tokens.AccessToken == "" {
		t.Fatal("missing token")
	}

	request, _ := http.NewRequest(
		http.MethodGet,
		server.URL+"/get?hello=1",
		nil,
	)

	request.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	request.Header.Set("X-Authenticated-User", "admin")

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		t.Fatalf("protected proxy: got %d", response.StatusCode)
	}

	var result map[string]string

	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}

	if result["user"] != "student" ||
		result["authorization"] != "" ||
		result["path"] != "/get?hello=1" {
		t.Fatalf("incorrect forwarded request: %#v", result)
	}
}