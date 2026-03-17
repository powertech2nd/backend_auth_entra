package main

import (
	"context"
	"fmt"
	"log"
	"net/http"

	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/confidential"
)

var (
    clientID     = "YOUR_CLIENT_ID"
    tenantID     = "YOUR_TENANT_ID"
    clientSecret = "YOUR_CLIENT_SECRET"
    redirectURI  = "http://localhost:8080/callback"
)

func loginHandler(w http.ResponseWriter, r *http.Request) {
    cred, _ := confidential.NewCredFromSecret(clientSecret)
    app, _ := confidential.New(clientID, cred,
        confidential.WithAuthority("https://login.microsoftonline.com/" + tenantID))

    authURL := app.AuthCodeURL("state", confidential.WithRedirectURI(redirectURI))
    http.Redirect(w, r, authURL, http.StatusFound)
}

func callbackHandler(w http.ResponseWriter, r *http.Request) {
    code := r.URL.Query().Get("code")
    cred, _ := confidential.NewCredFromSecret(clientSecret)
    app, _ := confidential.New(clientID, cred,
        confidential.WithAuthority("https://login.microsoftonline.com/" + tenantID))

    result, err := app.AcquireTokenByAuthCode(context.Background(), code,
        confidential.WithRedirectURI(redirectURI))
    if err != nil {
        http.Error(w, "Token exchange failed: "+err.Error(), http.StatusInternalServerError)
        return
    }

    newResult, err := app.AcquireTokenSilent(context.Background(), confidential.WithScopes([]string{"User.Read"}))
if err != nil {
    // fallback: use refresh token
}

    fmt.Fprintf(w, "ID Token: %s\nAccess Token: %s\n", result.IDToken, result.AccessToken)
    // ⚠️ Do not send refresh token to frontend — store securely in backend
}

func main() {
    http.HandleFunc("/login", loginHandler)
    http.HandleFunc("/callback", callbackHandler)
    log.Println("Server running at http://localhost:8080")
    log.Fatal(http.ListenAndServe(":8080", nil))
}
