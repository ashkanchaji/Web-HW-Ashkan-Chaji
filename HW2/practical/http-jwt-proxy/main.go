package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"
)

type credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type jwtHeader struct {
	Algorithm string `json:"alg"`
	Type      string `json:"typ"`
}

type jwtClaims struct {
	Subject   string `json:"sub"`
	Issuer    string `json:"iss"`
	Audience  string `json:"aud"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

type app struct {
	secret   []byte
	username string
	password string
	backend  *url.URL
}

func main() {
	secret := os.Getenv("JWT_SECRET")
	username := os.Getenv("APP_USER")
	password := os.Getenv("APP_PASSWORD")
	backend := os.Getenv("BACKEND_URL")

	if len(secret) < 32 || username == "" || len(password) < 12 {
		log.Fatal("set JWT_SECRET (at least 32 characters), APP_USER and APP_PASSWORD (at least 12 characters)")
	}

	if backend == "" {
		backend = "http://legacy:8081"
	}

	u, err := url.Parse(backend)
	if err != nil || u.Scheme != "http" || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		log.Fatal("BACKEND_URL must be a plain internal http URL")
	}

	a := &app{
		secret:   []byte(secret),
		username: username,
		password: password,
		backend:  u,
	}

	server := &http.Server{
		Addr:              ":8080",
		Handler:           a.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	log.Print("JWT reverse proxy listening on :8080")
	log.Fatal(server.ListenAndServe())
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/auth/login", a.login)

	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(a.backend)

			r.Out.Header.Del("Authorization")
			r.Out.Header.Del("X-Authenticated-User")

			if subject, ok := r.In.Context().Value(userContextKey{}).(string); ok {
				r.Out.Header.Set("X-Authenticated-User", subject)
			}

			r.SetXForwarded()
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("backend request failed: %v", err)
			http.Error(w, "backend unavailable", http.StatusBadGateway)
		},
	}

	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorization := r.Header.Values("Authorization")

		if len(authorization) != 1 {
			unauthorized(w)
			return
		}

		fields := strings.Fields(authorization[0])

		if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
			unauthorized(w)
			return
		}

		claims, err := verifyJWT(fields[1], a.secret, time.Now())

		if err != nil {
			unauthorized(w)
			return
		}

		ctx := contextWithUser(r.Context(), claims.Subject)
		proxy.ServeHTTP(w, r.WithContext(ctx))
	}))

	return mux
}

type userContextKey struct{}

func contextWithUser(ctx context.Context, subject string) context.Context {
	return context.WithValue(ctx, userContextKey{}, subject)
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="legacy-service"`)
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if t := r.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(t), "application/json") {
		http.Error(w, "expected application/json", http.StatusUnsupportedMediaType)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	defer r.Body.Close()

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()

	var input credentials

	if err := decoder.Decode(&input); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	givenUser := sha256.Sum256([]byte(input.Username))
	expectedUser := sha256.Sum256([]byte(a.username))
	givenPass := sha256.Sum256([]byte(input.Password))
	expectedPass := sha256.Sum256([]byte(a.password))

	if subtle.ConstantTimeCompare(givenUser[:], expectedUser[:]) != 1 ||
		subtle.ConstantTimeCompare(givenPass[:], expectedPass[:]) != 1 {
		unauthorized(w)
		return
	}

	now := time.Now()

	claims := jwtClaims{
		Subject:   input.Username,
		Issuer:    "auth-proxy",
		Audience:  "legacy-service",
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(15 * time.Minute).Unix(),
	}

	token, err := createJWT(claims, a.secret)

	if err != nil {
		http.Error(w, "could not issue token", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")

	if err := json.NewEncoder(w).Encode(map[string]any{
		"access_token": token,
		"token_type":   "Bearer",
		"expires_in":   900,
	}); err != nil {
		log.Printf("writing login response: %v", err)
	}
}

func createJWT(c jwtClaims, secret []byte) (string, error) {
	h, err := json.Marshal(jwtHeader{
		Algorithm: "HS256",
		Type:      "JWT",
	})

	if err != nil {
		return "", err
	}

	p, err := json.Marshal(c)

	if err != nil {
		return "", err
	}

	message := base64.RawURLEncoding.EncodeToString(h) +
		"." +
		base64.RawURLEncoding.EncodeToString(p)

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(message))

	return message + "." +
		base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func verifyJWT(token string, secret []byte, now time.Time) (jwtClaims, error) {
	invalid := errors.New("invalid token")
	var c jwtClaims

	if len(token) > 4096 {
		return c, invalid
	}

	parts := strings.Split(token, ".")

	if len(parts) != 3 {
		return c, invalid
	}

	headerBytes, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return c, invalid
	}

	payloadBytes, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return c, invalid
	}

	signature, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil {
		return c, invalid
	}

	var h jwtHeader

	if err := json.Unmarshal(headerBytes, &h); err != nil ||
		h.Algorithm != "HS256" || h.Type != "JWT" {
		return c, invalid
	}

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(parts[0] + "." + parts[1]))

	if !hmac.Equal(mac.Sum(nil), signature) {
		return c, invalid
	}

	if err := json.Unmarshal(payloadBytes, &c); err != nil {
		return c, invalid
	}

	if c.Subject == "" ||
		c.Issuer != "auth-proxy" ||
		c.Audience != "legacy-service" ||
		c.IssuedAt <= 0 ||
		c.ExpiresAt <= c.IssuedAt ||
		now.Unix() >= c.ExpiresAt ||
		c.IssuedAt > now.Unix()+30 ||
		c.ExpiresAt-c.IssuedAt > 900 {
		return c, invalid
	}

	return c, nil
}