package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gorilla/sessions"
	"github.com/joho/godotenv"
	"golang.org/x/oauth2"
)

const refreshTokenCookie = "refresh_token"

var (
    store         *sessions.CookieStore
    oauthConfig   *oauth2.Config
    oidcProvider  *oidc.Provider
    oidcVerifier  *oidc.IDTokenVerifier
    baseURL       string
    tenantID      string
    clientID      string
    clientSecret  string
    sessionName   = "entra_demo_session"
)

func main() {
	// --- Load config from env ---
	godotenv.Load()

	tenantID = os.Getenv("ENTRA_TENANT_ID")
	clientID = os.Getenv("ENTRA_CLIENT_ID")
    clientSecret = os.Getenv("ENTRA_CLIENT_SECRET") // required for confidential backend
    baseURL = os.Getenv("BASE_URL")
    if baseURL == "" {
        baseURL = "http://localhost:8080"
    }
    sessionKey := os.Getenv("SESSION_KEY") // e.g., a 32+ byte random base64 string

    // --- Sessions ---
    store = sessions.NewCookieStore([]byte(sessionKey))
    store.Options = &sessions.Options{
        Path:     "/",
        MaxAge:   86400 * 1, // 1 day
        HttpOnly: true,
        SameSite: http.SameSiteLaxMode,
        // In production:
        // Secure: true,
    }

    ctx := context.Background()
    issuer := fmt.Sprintf("https://login.microsoftonline.com/%s/v2.0", tenantID)

    // --- OIDC Provider discovery ---
    var err error
    oidcProvider, err = oidc.NewProvider(ctx, issuer)
    if err != nil {
        log.Fatalf("Failed to get OIDC provider: %v", err)
    }

    // --- OAuth2 config ---
    oauthConfig = &oauth2.Config{
        ClientID:     clientID,
        ClientSecret: clientSecret,
        Endpoint:     oidcProvider.Endpoint(),
        RedirectURL:  baseURL + "/auth/callback",
        Scopes:       []string{"openid", "profile", "email", "offline_access"},
    }

    // --- ID Token verifier ---
    oidcVerifier = oidcProvider.Verifier(&oidc.Config{
        ClientID: clientID,
    })

    // --- Routes ---
    http.HandleFunc("/", serveIndex)
    http.HandleFunc("/api/me", handleMe)
    http.HandleFunc("/login", handleLogin)
    http.HandleFunc("/auth/callback", handleCallback)
    http.HandleFunc("/auth/refresh", handleRefresh)
    http.HandleFunc("/logout", handleLogout)

    // static assets
    fs := http.FileServer(http.Dir("static"))
    http.Handle("/static/", http.StripPrefix("/static/", fs))

    addr := ":8080"
    log.Printf("Listening on %s ...", addr)
    log.Fatal(http.ListenAndServe(addr, nil))
}

func serveIndex(w http.ResponseWriter, r *http.Request) {
    http.ServeFile(w, r, "static/index.html")
}

func handleLogin(w http.ResponseWriter, r *http.Request) {
    session, _ := store.Get(r, sessionName)

    // Generate state and PKCE
    state := randString(32)
    codeVerifier := randString(64)
    codeChallenge := pkceS256(codeVerifier)

    // Save state for CSRF validation and code_verifier for PKCE exchange in callback
    session.Values["oauth_state"] = state
    session.Values["code_verifier"] = codeVerifier
    _ = session.Save(r, w)

    authURL := oauthConfig.AuthCodeURL(
        state,
        oauth2.SetAuthURLParam("code_challenge", codeChallenge), // what is this used for ?
        oauth2.SetAuthURLParam("code_challenge_method", "S256"),
    )

    http.Redirect(w, r, authURL, http.StatusFound)
}



func handleCallback(w http.ResponseWriter, r *http.Request) {
    ctx := r.Context()

    // Retrieve the session and extract the saved state and code_verifier
    session, _ := store.Get(r, sessionName)
    stateExpected, _ := session.Values["oauth_state"].(string)
    codeVerifier, _ := session.Values["code_verifier"].(string)
    log.Printf("[callback] session: %+v", session.Values)
    log.Printf("[callback] stateExpected: %s", stateExpected)
    log.Printf("[callback] codeVerifier: %s", codeVerifier)

    // Validate the state param against the session to prevent CSRF attacks
    if r.URL.Query().Get("state") != stateExpected || stateExpected == "" || codeVerifier == "" {
        http.Error(w, "invalid state or PKCE flow", http.StatusBadRequest)
        return
    }

    // Ensure the authorization code is present in the callback URL
    code := r.URL.Query().Get("code")
    log.Printf("[callback] code: %s", code)
    if code == "" {
        http.Error(w, "missing code", http.StatusBadRequest)
        return
    }

    // Exchange the authorization code for tokens, sending code_verifier to complete PKCE
    token, err := oauthConfig.Exchange(ctx, code,
        oauth2.SetAuthURLParam("code_verifier", codeVerifier),
    )
    log.Printf("[callback] token: %+v", token)
    if err != nil {
        http.Error(w, "failed to exchange token: "+err.Error(), http.StatusBadRequest)
        return
    }

    // Extract the raw ID token string from the token response
    rawIDToken, ok := token.Extra("id_token").(string)
    log.Printf("[callback] rawIDToken: %s", rawIDToken)
    if !ok || rawIDToken == "" {
        http.Error(w, "no id_token in token response", http.StatusBadRequest)
        return
    }

    // Verify the ID token signature and claims using the OIDC verifier
    idToken, err := oidcVerifier.Verify(ctx, rawIDToken)
    log.Printf("[callback] idToken: %+v", idToken)
    if err != nil {
        http.Error(w, "failed to verify ID token: "+err.Error(), http.StatusUnauthorized)
        return
    }

    // Parse the user identity claims from the verified ID token
    var claims struct {
        Sub               string `json:"sub"`
        Name              string `json:"name"`
        PreferredUsername string `json:"preferred_username"`
        Email             string `json:"email"`
        GivenName         string `json:"given_name"`
        FamilyName        string `json:"family_name"`
        Nonce             string `json:"nonce"`
    }
    if err := idToken.Claims(&claims); err != nil {
        http.Error(w, "failed to parse claims: "+err.Error(), http.StatusInternalServerError)
        return
    }
    log.Printf("[callback] claims: %+v", claims)

    // Clean up PKCE and state from session
    delete(session.Values, "oauth_state")
    delete(session.Values, "code_verifier")
    _ = session.Save(r, w)

    // Store refresh_token in HttpOnly cookie (never accessible by JS)
    http.SetCookie(w, &http.Cookie{
        Name:     refreshTokenCookie,
        Value:    token.RefreshToken,
        Path:     "/",
        MaxAge:   86400 * 30,
        HttpOnly: true,
        SameSite: http.SameSiteLaxMode,
        // Secure: true,
    })

    // Redirect to frontend — frontend will call /auth/refresh to get the access_token
    http.Redirect(w, r, "/", http.StatusFound)
}

func handleMe(w http.ResponseWriter, r *http.Request) {
    // Extract id_token from Authorization: Bearer <token> header
    auth := strings.TrimSpace(r.Header.Get("Authorization"))
    _, idTokenRaw, found := strings.Cut(auth, "Bearer ")
    log.Printf("[handleMe] Authorization header: %s", auth)
    if !found || idTokenRaw == "" {
        http.Error(w, "unauthorized", http.StatusUnauthorized)
        return
    }

    // Verify the id_token using the OIDC verifier
    ctx := r.Context()
    idToken, err := oidcVerifier.Verify(ctx, idTokenRaw)
    if err != nil {
        http.Error(w, "invalid token: "+err.Error(), http.StatusUnauthorized)
        return
    }

    // Parse claims from the verified token
    var claims struct {
        Sub               string `json:"sub"`
        Name              string `json:"name"`
        PreferredUsername string `json:"preferred_username"`
        Email             string `json:"email"`
    }
    if err := idToken.Claims(&claims); err != nil {
        http.Error(w, "failed to parse claims", http.StatusInternalServerError)
        return
    }

    w.Header().Set("Content-Type", "application/json")
    _ = json.NewEncoder(w).Encode(map[string]any{
        "sub":      claims.Sub,
        "name":     firstNonEmpty(claims.Name, claims.PreferredUsername, claims.Email),
        "email":    claims.Email,
        "login_at": time.Now().UTC().Format(time.RFC3339),
    })
}

func handleRefresh(w http.ResponseWriter, r *http.Request) {
    // Read refresh_token from HttpOnly cookie
    cookie, err := r.Cookie(refreshTokenCookie)
    if err != nil || cookie.Value == "" {
        http.Error(w, "no refresh token", http.StatusUnauthorized)
        return
    }

    // Use the refresh_token to obtain a new access_token
    ts := oauthConfig.TokenSource(r.Context(), &oauth2.Token{
        RefreshToken: cookie.Value,
    })
    newToken, err := ts.Token()
    if err != nil {
        http.Error(w, "failed to refresh token: "+err.Error(), http.StatusUnauthorized)
        return
    }

    // Update the refresh_token cookie if a new one was issued
    if newToken.RefreshToken != "" && newToken.RefreshToken != cookie.Value {
        http.SetCookie(w, &http.Cookie{
            Name:     refreshTokenCookie,
            Value:    newToken.RefreshToken,
            Path:     "/",
            MaxAge:   86400 * 30,
            HttpOnly: true,
            SameSite: http.SameSiteLaxMode,
            // Secure: true,
        })
    }

    // Return the new access_token and id_token to the frontend
    w.Header().Set("Content-Type", "application/json")
    _ = json.NewEncoder(w).Encode(map[string]any{
        "access_token": newToken.AccessToken,
        "id_token":     newToken.Extra("id_token"),
        "expires_in":   time.Until(newToken.Expiry).Seconds(),
    })
}

func handleLogout(w http.ResponseWriter, r *http.Request) {
    // Clear the refresh_token HttpOnly cookie
    http.SetCookie(w, &http.Cookie{
        Name:     refreshTokenCookie,
        Value:    "",
        Path:     "/",
        MaxAge:   -1,
        HttpOnly: true,
    })

    // Redirect to Microsoft logout (front-channel)
    logoutURL := fmt.Sprintf(
        "https://login.microsoftonline.com/%s/oauth2/v2.0/logout?post_logout_redirect_uri=%s",
        tenantID, urlQueryEscape(baseURL),
    )
    http.Redirect(w, r, logoutURL, http.StatusFound)
}

// --- Helpers ---

func mustEnv(key string) string {
    v := os.Getenv(key)
    if v == "" {
        log.Fatalf("missing required env var %s", key)
    }
    return v
}
func getEnv(key, def string) string {
    v := os.Getenv(key)
    if v == "" {
        return def
    }
    return v
}
func randString(n int) string {
    b := make([]byte, n)
    if _, err := rand.Read(b); err != nil {
        panic(err)
    }
    return base64.RawURLEncoding.EncodeToString(b)
}
func pkceS256(verifier string) string {
    h := sha256.Sum256([]byte(verifier))
    return base64.RawURLEncoding.EncodeToString(h[:])
}
func firstNonEmpty(vals ...string) string {
    for _, v := range vals {
        if v != "" {
            return v
        }
    }
    return ""
}
func urlQueryEscape(s string) string {
    // simple replacement to avoid importing net/url twice in snippets
    // (you can use url.QueryEscape in real code)
    return s
}
