# Google Cloud Platform — OAuth Setup Guide

This guide walks you through setting up Google OAuth for your IAM microservice. After following these steps, users will be able to sign in with their Google accounts via `POST /api/auth/oauth/google`.

---

## Prerequisites

- A Google account with access to [Google Cloud Console](https://console.cloud.google.com)
- Your IAM microservice deployed (or running locally for testing)

---

## Step 1: Create a Google Cloud Project

1. Go to [Google Cloud Console](https://console.cloud.google.com)
2. Click the project dropdown at the top → **New Project**
3. Enter a project name (e.g., `bindu-iam-auth`)
4. Select your organization (if applicable)
5. Click **Create**
6. Wait for the project to be created, then select it from the dropdown

---

## Step 2: Configure the OAuth Consent Screen

1. In the left sidebar, navigate to **APIs & Services → OAuth consent screen**
2. Select **External** user type (unless this is an internal-only org app)
3. Click **Create**
4. Fill in the required fields:

| Field | Value |
|-------|-------|
| **App name** | Your app name (e.g., "Bindu RMS") |
| **User support email** | Your support email |
| **App logo** | (Optional) Upload your app logo |
| **App domain** | Your production domain (e.g., `bindu.app`) |
| **Developer contact email** | Your email |

5. Click **Save and Continue**

### Scopes

6. Click **Add or Remove Scopes**
7. Add the following scopes:
   - `openid` — required for ID token
   - `email` — required to get the user's email
   - `profile` — required to get the user's name and picture
8. Click **Save and Continue**

### Test Users (while in "Testing" status)

9. Add any Google accounts you want to test with
10. Click **Save and Continue**

> [!IMPORTANT]
> While in "Testing" mode, only listed test users can authenticate. To allow any Google user, you must publish the app (Step 6).

---

## Step 3: Create OAuth Credentials

1. Navigate to **APIs & Services → Credentials**
2. Click **+ Create Credentials → OAuth client ID**
3. Select **Web application** as the application type
4. Fill in:

| Field | Value |
|-------|-------|
| **Name** | `bindu-iam-backend` (or any descriptive name) |
| **Authorized JavaScript origins** | Your frontend URLs (see below) |
| **Authorized redirect URIs** | Your frontend callback URLs (see below) |

### For local development:

```
Authorized JavaScript origins:
  http://localhost:3000
  http://localhost:5173

Authorized redirect URIs:
  http://localhost:3000/auth/callback
  http://localhost:5173/auth/callback
```

### For production:

```
Authorized JavaScript origins:
  https://your-domain.com
  https://app.your-domain.com

Authorized redirect URIs:
  https://your-domain.com/auth/callback
  https://app.your-domain.com/auth/callback
```

5. Click **Create**
6. **Copy the Client ID** — you'll need this for both the frontend and backend

> [!CAUTION]
> Never commit the Client Secret to version control. For the backend ID-token verification flow used by this IAM service, you only need the **Client ID** (not the secret). The secret is only needed if you're doing a server-side authorization code exchange, which this architecture does NOT use.

---

## Step 4: Configure Your Backend

Set the `GOOGLE_OAUTH_CLIENT_ID` environment variable with the Client ID from Step 3:

### Local development (shell):
```bash
export GOOGLE_OAUTH_CLIENT_ID="123456789-abcdef.apps.googleusercontent.com"
```

### Or in `application.yaml`:
```yaml
iam:
  oauth:
    google:
      client-id: "123456789-abcdef.apps.googleusercontent.com"
```

### Docker / Kubernetes:
```yaml
# docker-compose.yml
environment:
  - GOOGLE_OAUTH_CLIENT_ID=123456789-abcdef.apps.googleusercontent.com
```

```yaml
# k8s secret
apiVersion: v1
kind: Secret
metadata:
  name: iam-secrets
stringData:
  GOOGLE_OAUTH_CLIENT_ID: "123456789-abcdef.apps.googleusercontent.com"
```

---

## Step 5: Frontend Integration

Your frontend needs to:

1. **Trigger Google Sign-In** (via Google's JS SDK or a redirect)
2. **Receive the ID token** from Google
3. **Send the ID token to your backend**

### Option A: Google Identity Services (recommended)

Add to your HTML:
```html
<script src="https://accounts.google.com/gsi/client" async></script>

<div id="g_id_onload"
     data-client_id="YOUR_CLIENT_ID"
     data-callback="handleGoogleLogin"
     data-auto_prompt="false">
</div>
<div class="g_id_signin" data-type="standard"></div>
```

```javascript
function handleGoogleLogin(response) {
  fetch('/api/auth/oauth/google', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ idToken: response.credential })
  })
  .then(res => res.json())
  .then(data => {
    if (data.tenantSelectionRequired) {
      // Show tenant picker with data.availableTenants
    } else {
      // Store data.accessToken and data.refreshToken
      localStorage.setItem('accessToken', data.accessToken);
      localStorage.setItem('refreshToken', data.refreshToken);
    }
  });
}
```

### Option B: React with `@react-oauth/google`

```bash
npm install @react-oauth/google
```

```jsx
import { GoogleOAuthProvider, GoogleLogin } from '@react-oauth/google';

function App() {
  return (
    <GoogleOAuthProvider clientId="YOUR_CLIENT_ID">
      <GoogleLogin
        onSuccess={async (credentialResponse) => {
          const res = await fetch('/api/auth/oauth/google', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ idToken: credentialResponse.credential })
          });
          const session = await res.json();
          // Handle session...
        }}
        onError={() => console.log('Login Failed')}
      />
    </GoogleOAuthProvider>
  );
}
```

---

## Step 6: Publish the App (Production)

1. Go to **APIs & Services → OAuth consent screen**
2. Click **Publish App**
3. If your app requests sensitive scopes, Google will require a **verification review** (takes 2-6 weeks)
4. For the scopes used here (`openid`, `email`, `profile`), verification is usually quick or not required

> [!NOTE]
> Until published, only test users added in Step 2 can authenticate. In production, you must publish to allow any Google user to sign in.

---

## Architecture Summary

```
┌─────────────┐     ┌──────────────────┐     ┌─────────────────┐
│   Frontend   │────▶│  Google Sign-In   │────▶│  Google Servers  │
│  (React/JS)  │◀────│  (JS SDK)        │◀────│  (OAuth 2.0)    │
└──────┬───────┘     └──────────────────┘     └─────────────────┘
       │ POST /api/auth/oauth/google
       │ { idToken: "eyJhbGc..." }
       ▼
┌──────────────────────────────────────────────────────────────┐
│  IAM Auth Service                                            │
│                                                              │
│  1. Fetch Google's JWKS (cached 1hr)                         │
│  2. Verify ID token signature (RS256)                        │
│  3. Check issuer = accounts.google.com                       │
│  4. Check audience = YOUR_CLIENT_ID                          │
│  5. Check email_verified = true                              │
│  6. Find or create User (provider = GOOGLE)                  │
│  7. Auto-provision personal Tenant + OWNER Membership        │
│  8. Issue access_token + refresh_token                       │
│                                                              │
│  Response: { accessToken, refreshToken, expiresAt }          │
└──────────────────────────────────────────────────────────────┘
```

---

## Troubleshooting

| Issue | Cause | Fix |
|-------|-------|-----|
| `Google ID token audience does not match client ID` | The `GOOGLE_OAUTH_CLIENT_ID` env var doesn't match the Client ID used in the frontend | Ensure both frontend and backend use the exact same Client ID |
| `Invalid Google ID token issuer` | The token wasn't issued by Google | Ensure the frontend is using the official Google Sign-In SDK |
| `Google account email is not verified` | The Google account has an unverified email | User needs to verify their email in Google account settings |
| `Failed to fetch Google JWKS` | Network issue reaching `googleapis.com` | Check firewall rules, ensure the server has outbound HTTPS access |
| Only test users can sign in | App is still in "Testing" mode | Publish the app in the OAuth consent screen |
