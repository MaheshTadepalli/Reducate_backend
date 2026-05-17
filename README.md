# Reducate Auth Service

Small Golang backend assignment with JWT authentication, SQLite persistence, role-based authorization, and a polished browser UI for quick review.

## Features

- `POST /signup` creates a user or admin account.
- `POST /login` verifies the password and returns a JWT.
- `GET /profile` is protected and returns the logged-in user's profile.
- `GET /users` is protected and admin-only.
- Passwords are hashed with PBKDF2-SHA256 using a per-user random salt.
- JWTs are signed with HMAC-SHA256 and expire after 24 hours.
- SQLite stores users in a single `users` table.

## Setup

Install Go 1.22+ and GCC, then run:

```bash
go mod tidy
go run ./cmd/server
```

Open:

```text
http://localhost:8080
```

Optional environment variables:

```bash
PORT=8080
DATABASE_PATH=auth.db
JWT_SECRET=replace-with-a-long-random-secret
```

On Windows PowerShell:

```powershell
$env:JWT_SECRET="replace-with-a-long-random-secret"
go run ./cmd/server
```

## API Examples

Signup:

```bash
curl -X POST http://localhost:8080/signup \
  -H "Content-Type: application/json" \
  -d '{"name":"Admin User","email":"admin@example.com","password":"password123","role":"admin"}'
```

Login:

```bash
curl -X POST http://localhost:8080/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@example.com","password":"password123"}'
```

Profile:

```bash
curl http://localhost:8080/profile \
  -H "Authorization: Bearer <token>"
```

Users:

```bash
curl http://localhost:8080/users \
  -H "Authorization: Bearer <admin-token>"
```

## Database Design

The service uses SQLite and creates this table automatically:

```sql
CREATE TABLE users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin', 'user')),
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
```

## Explanation Points

Authentication flow: signup hashes the password, stores the user, and returns a JWT. Login fetches the user by email, verifies the password hash, and returns a fresh JWT.

JWT handling: tokens contain user id, email, role, issued time, and expiry. The middleware validates the HMAC signature and expiry before allowing protected routes.

Route protection: `/profile` requires any valid token. `/users` first requires a valid token, then checks that the JWT role is `admin`.

Technical decision: SQLite keeps the assignment simple to run locally, while the code still uses a small store layer so it can be moved to PostgreSQL later.
