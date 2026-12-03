# Laravel API Authentication

This project provides JSON email-and-password authentication endpoints for the Flutter client. API access tokens are signed JWTs issued with `php-open-source-saver/jwt-auth`.
Use HTTPS in production because access tokens are bearer credentials.

## Setup

Generate a unique signing secret for each environment and migrate the database:

```powershell
php artisan jwt:secret
php artisan migrate
```

Do not commit `JWT_SECRET` or reuse the same value between environments. Configure a shared cache store in production so token revocations apply across all application instances.

Start the local API server:

```powershell
php artisan serve
```

The examples below use `http://127.0.0.1:8000`. Replace it with your API base URL.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/auth/register` | Register and return an access token |
| `POST` | `/api/auth/login` | Sign in and return an access token |
| `POST` | `/api/auth/logout` | Revoke the current access token |
| `POST` | `/api/auth/refresh` | Rotate an access token |
| `GET` | `/api/auth/me` | Return the current user |

Register and login are public. Logout and `me` require a bearer access token. Refresh accepts the bearer token (or a `refresh_token` JSON field) without the authentication middleware so an expired access token can be rotated during its refresh window.

## Register and login

Send a JSON request to `/api/auth/register`:

```json
{
  "name": "Example User",
  "email": "user@example.com",
  "password": "a-strong-password"
}
```

Registration requires a name, a unique valid email, and a password of at least 12 characters. Email addresses are trimmed and lowercased.

Successful registration returns HTTP `201`; login returns HTTP `200`. Both keep the JSON response envelope and include a signed JWT under `data.access_token`:

```json
{
  "success": true,
  "message": "Logged in successfully.",
  "data": {
    "access_token": "eyJ...",
    "token_type": "bearer",
    "expires_in": 900,
    "user": {
      "id": "1",
      "name": "Example User",
      "email": "user@example.com",
      "avatar": null
    }
  }
}
```

Invalid credentials return HTTP `401`. Login attempts are limited to 5 failed attempts per email/IP combination and 30 failed attempts per IP per minute. A limited request returns HTTP `429` and a `Retry-After` header.

## Use the access token

Include the access token in the `Authorization` header:

```http
Authorization: Bearer <access_token>
Accept: application/json
```

The token expires after 15 minutes by default. Missing, invalid, expired, or revoked tokens return HTTP `401`. `/api/auth/me` returns the user under `data.user`.

## Refresh tokens

Send the current JWT as a bearer token to `/api/auth/refresh`:

```http
Authorization: Bearer <current_access_token>
Accept: application/json
```

The endpoint returns a new `data.access_token` and invalidates the old token. Replace the stored access token with the new one. The default refresh window is 30 days from token issuance; after that, the user must log in again. For compatibility, the current JWT can also be sent in a JSON `refresh_token` field.

## Logout

Send `POST /api/auth/logout` with the access-token bearer header. It revokes that JWT, preventing further use. The response is:

```json
{
  "success": true,
  "message": "Logged out successfully."
}
```

## Errors

Validation errors return HTTP `422`:

```json
{
  "success": false,
  "message": "The given data was invalid.",
  "errors": {
    "email": ["The email field must be a valid email address."]
  }
}
```

Authentication errors return HTTP `401` with `success: false`, a `message`, and an `errors` object. Login throttling returns HTTP `429`.

## Tests

Run the test suite with:

```powershell
php artisan test
```

The auth feature tests cover registration, validation, login, throttling, JWT authentication and expiry, token refresh/rotation, and logout revocation.
# l_f_api
