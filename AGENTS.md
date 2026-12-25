# AI Assistant Integration Guide (`epicauth` Go SDK)

This document defines strict rules for AI coding assistants (Cursor, Antigravity, GitHub Copilot, Claude, ChatGPT, etc.) integrating the `github.com/EpicAuth/EpicAuth-Go-SDK` package into a user's Go project.

---

## 1. Mandatory Rule: Ask the User for Real Credentials First

**NEVER silently hardcode fake or placeholder credentials and present the integration as ready-to-run.**

Before generating final working integration code, you **MUST ask the user** for their EpicAuth application credentials:

1. **`Name`** — Application Name (`epicauth.Config.Name`)
2. **`OwnerID`** — Owner ID (`epicauth.Config.OwnerID`)
3. **`Version`** — Application Version (e.g., `"1.0.0"`, `epicauth.Config.Version`)

*(Note: EpicAuth API v1.3 used by this Go SDK does **not** require a `secret` field.)*

If the user has not provided real credentials yet, you may show a structural skeleton reading from `os.Getenv(...)` accompanied by an explicit note asking them to supply their real values from **https://epicauth.cc/app**, but never present it as ready-to-run without asking first.

Direct the user to obtain these values from the EpicAuth Dashboard:

> **https://epicauth.cc/app**
> - **App Name (`Name`)**: Manage Applications → Application Name
> - **Owner ID (`OwnerID`)**: Account Settings → OwnerID
> - **Version (`Version`)**: Your application's configured version (e.g., `1.0.0`)

### Credential Storage Best Practice

- **Prefer environment variables** loaded via `os.Getenv(...)` rather than committing credentials to source control:
  - App config: `EPICAUTH_APP_NAME`, `EPICAUTH_OWNER_ID`, `EPICAUTH_APP_VERSION`
  - Auth inputs: `EPICAUTH_LICENSE` (license flows), or `EPICAUTH_USERNAME` / `EPICAUTH_PASSWORD` / `EPICAUTH_2FA_CODE` (login flows)
- Ensure `.env` is listed in `.gitignore`.

---

## 2. Mandatory Rule: Single-Instance Session Lifecycle

`*epicauth.Client` encapsulates server-side session state (`sessionID`, `initialized`, `userData`, `appData`) privately inside the client instance.

- **Construct once, `Init(ctx)` once**: Create `*epicauth.Client` once at startup via `epicauth.New(...)`, call `client.Init(ctx)` once, and reuse that **same** `*Client` for every subsequent call (`License`, `Login`, `Register`, `Var`, `GetVar`, `SetVar`, `File`, `Check`, `Logout`, etc.).
- **Never recreate `*Client` per request or per handler**: Constructing a new `*Client` starts an uninitialized instance with no session ID. Re-running `Init(ctx)` creates duplicate server sessions and risks rate-limiting or session invalidation.
- **Multi-app exception**: The single-instance rule means **one `*Client` per EpicAuth application**. Only construct separate `*Client` instances if the same process intentionally connects to *different* EpicAuth applications.
- **Never pass `session_id` manually**: `sessionID` is private and automatically attached to every session-bound request.
- **Do not wrap `*Client` in an external `sync.Mutex`**:
  - `*epicauth.Client` is concurrency-safe internally (`sync.RWMutex` for state reads/writes and a dedicated `sync.Mutex` for `Init`/`Logout` transitions).
  - Pass the same `*epicauth.Client` directly to goroutines, HTTP handlers, or dependency-injected services.

---

## 3. Verified Go API Quick-Check (Avoid Common Hallucinations)

Always verify your generated Go code against these exact names and signatures:

| Concept | Correct Go API | Common Mistake to Avoid |
|---|---|---|
| Import path | `epicauth "github.com/EpicAuth/EpicAuth-Go-SDK"` | Guessing a different package path |
| Client construction | `epicauth.New(epicauth.Config{Name: ..., OwnerID: ..., Version: ...})` | Using `OwnerId` or `NewClient` |
| Context parameter | First parameter on all network methods: `client.Init(ctx)` | Omitting `context.Context` |
| Reading user data | `user, ok := client.UserData()` (returns owned value copy) | Accessing `client.UserData` as a field |
| Reading app stats | `stats, ok := client.AppData()` (returns owned value copy) | Accessing `client.AppData` as a field |
| Checking init state | `client.IsInitialized()` or `client.CheckInit()` | Accessing `client.Initialized` directly |
| License auth | `client.License(ctx, key)` or `client.LicenseWithOptions(ctx, epicauth.LicenseOptions{...})` | Passing `sessionID` manually |
| User login + 2FA | `client.Login(ctx, epicauth.LoginOptions{Username: u, Password: p, Code: code})` | Passing positional string args to `Login` |
| Error matching | `errors.Is(err, epicauth.ErrNotInitialized)` / `errors.As(err, &apiErr)` | String-matching `err.Error()` |

---

## 4. Reference Integration Template

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	epicauth "github.com/EpicAuth/EpicAuth-Go-SDK"
)

func main() {
	client, err := epicauth.New(epicauth.Config{
		Name:    os.Getenv("EPICAUTH_APP_NAME"),
		OwnerID: os.Getenv("EPICAUTH_OWNER_ID"),
		Version: os.Getenv("EPICAUTH_APP_VERSION"),
	})
	if err != nil {
		log.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Initialize once at startup
	if err := client.Init(ctx); err != nil {
		log.Fatal(err)
	}

	// 2. Authenticate on the same instance
	if err := client.License(ctx, os.Getenv("EPICAUTH_LICENSE")); err != nil {
		log.Fatal(err)
	}

	if user, ok := client.UserData(); ok {
		fmt.Printf("Logged in as %s (subscription: %s)\n", user.Username, user.Subscription)
	}

	// 3. Share the same *Client across goroutines safely
	go func() {
		if valid, err := client.Check(context.Background()); err == nil {
			fmt.Printf("Background session check: %v\n", valid)
		}
	}()
}
```

For full details, see [docs/getting-started.md](docs/getting-started.md), [docs/session-lifecycle.md](docs/session-lifecycle.md), and [docs/api-reference.md](docs/api-reference.md).
