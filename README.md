# Backend Auth Entra

A Go backend that implements authentication using Microsoft Entra ID (Azure AD) with OAuth2 + OIDC and PKCE flow.

## Prerequisites

- Go 1.26+
- A Microsoft Entra ID (Azure AD) app registration with:
  - A client secret
  - Redirect URI set to `http://localhost:8080/auth/callback`
  - Scopes: `openid`, `profile`, `email`, `offline_access`

## Setup

### 1. Clone and install dependencies

```bash
go mod tidy
```

### 2. Configure environment variables

Create a `.env` file in the project root:

```env
ENTRA_TENANT_ID=<your-tenant-id>
ENTRA_CLIENT_ID=<your-client-id>
ENTRA_CLIENT_SECRET=<your-client-secret>
SESSION_KEY=<random-32+-byte-base64-string>
BASE_URL=http://localhost:8080
```

To generate a secure `SESSION_KEY`:

```bash
openssl rand -base64 32
```

### 3. Run the server

```bash
go run main.go
```

The server will start on `http://localhost:8080`.

## Routes

| Method | Path | Description |
|--------|------|-------------|
| GET | `/` | Serves the frontend index page |
| GET | `/login` | Initiates the OAuth2 + PKCE login flow |
| GET | `/auth/callback` | Handles the OAuth2 callback from Microsoft |
| GET | `/api/me` | Returns the authenticated user's info (JSON) |
| GET | `/logout` | Clears the session and redirects to Microsoft logout |

## Auth Flow

1. User visits `/login`
2. Server generates a random `state` (CSRF protection) and `codeVerifier` (PKCE), saves them in the session, then redirects to Microsoft login
3. Microsoft redirects back to `/auth/callback` with an authorization `code`
4. Server validates the `state`, exchanges the `code` + `codeVerifier` for tokens
5. Server verifies the ID token, extracts user claims, and stores them in the session
6. User is redirected to `/`

## API

### `GET /api/me`

Returns the current authenticated user. Requires an active session.

```json
{
  "sub": "<user-id>",
  "name": "<display-name>",
  "email": "<email>",
  "login_at": "2024-01-01T00:00:00Z"
}
```

Returns `401 Unauthorized` if not logged in.

## Production Notes

- Set `Secure: true` in session options when running over HTTPS
- Do not commit `.env` to version control
- Store `token.AccessToken` in a server-side cache if you need to call Microsoft Graph API
