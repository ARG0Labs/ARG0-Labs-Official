# ARG0-Labs Official

Official bilingual portal for ARG0-Labs. The static site is published from `page/`; Cloudflare Pages Functions in `functions/` provide the account API.

## Project layout

```text
ARG0-Labs-Official/
├── page/                         # Cloudflare Pages build output
│   ├── index.html
│   └── assets/arg0-labs.png      # Add the official logo here
├── functions/
│   ├── _lib/auth.js
│   └── api/auth/
│       ├── register.js
│       ├── login.js
│       ├── logout.js
│       └── me.js
└── migrations/
    └── 0001_initial.sql
```

## Cloudflare Pages settings

- Framework preset: `None`
- Build command: leave empty
- Build output directory: `page`
- Root directory: repository root
- Production branch: `main`

Keep the `functions/` directory at the repository root. Pages Functions are deployed with the Git-connected Pages project, not by uploading only the `page/` folder.

## Configure the account database

1. In Cloudflare, open **Storage & databases → D1 SQL Database** and create a database named `arg0-labs-db` (or another name you prefer).
2. Open the database's SQL console and execute the complete contents of `migrations/0001_initial.sql`.
3. Open **Workers & Pages → arg0-labs-official → Settings → Bindings**.
4. Add a **D1 database** binding:
   - Variable name: `DB`
   - D1 database: `arg0-labs-db` (or the name you created)
5. Save and trigger a new deployment of the Pages project.
6. Test `/api/auth/me`. It should return `{"authenticated":false}` when you are signed out.

The D1 binding name must be exactly `DB`; the Functions use `context.env.DB`.

## Account API

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/auth/register` | Create an account and sign in |
| `POST` | `/api/auth/login` | Sign in |
| `POST` | `/api/auth/logout` | Revoke the current session |
| `GET` | `/api/auth/me` | Return the current session user |

Registration fields:

```json
{
  "username": "example_user",
  "email": "user@example.com",
  "password": "a-password-with-12-or-more-characters"
}
```

Login fields:

```json
{
  "email": "user@example.com",
  "password": "a-password-with-12-or-more-characters"
}
```

## Security included in this first account release

- Passwords are derived with PBKDF2-HMAC-SHA-256 (310,000 iterations) using a unique random salt per account.
- Session tokens are random, stored in D1 only as SHA-256 hashes, and sent in `HttpOnly`, `Secure`, `SameSite=Lax` cookies.
- Sessions expire after seven days.
- Mutating requests reject cross-origin `Origin` headers.
- Login attempts are throttled by normalized email after repeated failures.
- Prepared SQL statements are used for user input.

## Not included yet

This is the first account milestone. Email verification, password reset, user profile editing, administrator roles, support tickets, and stronger edge-level rate limiting still need to be designed and implemented before treating the account system as a mature public service. Do not use this as a production identity provider for sensitive information yet.

## Local development

Use a current Wrangler release and Pages local development. Create a local D1 database binding named `DB`, apply the migration to the local database, and run Pages with the `page` output directory. Never point local experiments at production D1 unless you intentionally mean to modify production data.
