# EpicAuth Go SDK

[![Go Reference](https://pkg.go.dev/badge/github.com/EpicAuth/EpicAuth-Go-SDK.svg)](https://pkg.go.dev/github.com/EpicAuth/EpicAuth-Go-SDK)
[![Go Report Card](https://goreportcard.com/badge/github.com/EpicAuth/EpicAuth-Go-SDK)](https://goreportcard.com/report/github.com/EpicAuth/EpicAuth-Go-SDK)
[![CI](https://github.com/EpicAuth/EpicAuth-Go-SDK/actions/workflows/ci.yml/badge.svg)](https://github.com/EpicAuth/EpicAuth-Go-SDK/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Official, idiomatic, **zero-dependency** Go SDK for [EpicAuth](https://epicauth.cc) — licensing, user authentication, hardware ID (HWID) locking, remote variables, protected files, webhooks, and Ed25519-verified sessions.

---

## Features

- **Zero Third-Party Dependencies**: Built purely on the Go standard library (`net/http`, `crypto/ed25519`, `crypto/sha256`, `encoding/json`, `context`, `sync`, `errors`).
- **Encapsulated Single-Instance Lifecycle**: Internal session state (`sessionID`, `initialized`, `userData`, `appData`) is managed privately inside `*epicauth.Client` — never threaded manually across calls.
- **Concurrency-Safe by Default**: Protected by `sync.RWMutex` with serialized `Init`/`Logout` lifecycle transitions and owned value-snapshot getters (`UserData()`, `AppData()`) that prevent data races.
- **Context-Aware Network Calls**: Every network method accepts `context.Context` as its first parameter for clean timeouts and cancellation.
- **Ed25519 Tamper & Replay Protection**: Verifies `x-signature-ed25519` and `x-signature-timestamp` (25-second anti-replay window) on every non-exempt API response.
- **Structured Error Handling**: Sentinel errors (`ErrNotInitialized`, `ErrAlreadyInitialized`, `ErrOutdatedVersion`, `ErrClockDesync`, `ErrBlacklisted`, etc.) and typed `*APIError` compatible with `errors.Is` and `errors.As`.
- **Cross-Platform HWID Fingerprinting**: Windows Registry `MachineGuid` (without flashing a console window) / SID fallback, Linux `/etc/machine-id`, macOS `IOPlatformSerialNumber`, and deterministic SHA-256 fallback.

---

## Installation

```bash
go get github.com/EpicAuth/EpicAuth-Go-SDK
```

---

## Quick Start

Retrieve your **App Name (`Name`)**, **Owner ID (`OwnerID`)**, and **Version (`Version`)** from the EpicAuth Dashboard at **[https://epicauth.cc/app](https://epicauth.cc/app)**.

> **Documentation & AI Guides:**
> - [Getting Started](docs/getting-started.md) · [Session Lifecycle](docs/session-lifecycle.md) · [API Reference](docs/api-reference.md)
> - AI coding assistants: see [llms.txt](llms.txt) and [AGENTS.md](AGENTS.md)

### 1. License Authentication

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"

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

	ctx := context.Background()

	// Initialize session once at startup
	if err := client.Init(ctx); err != nil {
		log.Fatal(err)
	}

	// Authenticate with a license key on the same instance
	if err := client.License(ctx, os.Getenv("EPICAUTH_LICENSE")); err != nil {
		log.Fatal(err)
	}

	if user, ok := client.UserData(); ok {
		fmt.Printf("Authenticated as: %s\n", user.Username)
		fmt.Printf("Subscription: %s\n", user.Subscription)
		fmt.Printf("HWID: %s\n", user.HWID)
		fmt.Printf("Expires: %d\n", user.Expires)
	}
}
```

### 2. Username & Password Login (with Optional 2FA)

```go
err := client.Login(ctx, epicauth.LoginOptions{
	Username: os.Getenv("EPICAUTH_USERNAME"),
	Password: os.Getenv("EPICAUTH_PASSWORD"),
	Code:     os.Getenv("EPICAUTH_2FA_CODE"), // optional
})
if err != nil {
	log.Fatal(err)
}
```

### 3. Variables, Files & Session Checks

```go
// Global dashboard variable
configVal, err := client.Var(ctx, "server_config")

// User-scoped variables
err = client.SetVar(ctx, "theme", "dark")
theme, err := client.GetVar(ctx, "theme")

// Protected binary file
data, err := client.File(ctx, "protected_asset_id")

// Validate active session
valid, err := client.Check(ctx)

// End session cleanly
err = client.Logout(ctx)
```

---

## Examples

Runnable examples are included under [`examples/`](examples/):

- [`examples/license_auth/main.go`](examples/license_auth/main.go) — License key authentication flow
- [`examples/login_user/main.go`](examples/login_user/main.go) — Username/password login with optional 2FA and app stats
- [`examples/shared_client/main.go`](examples/shared_client/main.go) — Sharing one initialized `*Client` across concurrent goroutines

---

## Releasing & Indexing on pkg.go.dev

This repository is structured as a standard Go module (`github.com/EpicAuth/EpicAuth-Go-SDK`) with a valid `LICENSE` file for automatic indexing on [pkg.go.dev](https://pkg.go.dev/github.com/EpicAuth/EpicAuth-Go-SDK).

To publish a new semantic version tag:

```bash
git tag v0.1.0
git push origin v0.1.0
```

Optionally trigger immediate indexing via the Go module proxy:

```bash
GOPROXY=proxy.golang.org go list -m github.com/EpicAuth/EpicAuth-Go-SDK@v0.1.0
```

---

## License

This project is licensed under the [MIT License](LICENSE).
