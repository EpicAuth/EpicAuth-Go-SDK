# Getting Started with `epicauth` (Go SDK)

This guide walks through installing the `epicauth` Go SDK, retrieving your application credentials from the EpicAuth Dashboard, and running a minimal working integration.

---

## 1. Install the Module

```bash
go get github.com/EpicAuth/EpicAuth-Go-SDK
```

The SDK uses only the Go standard library (Go 1.22+) and requires no external dependencies or CGo.

---

## 2. Get Your Credentials from the EpicAuth Dashboard

Sign in to **[https://epicauth.cc/app](https://epicauth.cc/app)** and select your application to gather:

- **`Name`** — Your Application Name (*Manage Applications → Application Name*)
- **`OwnerID`** — Your Owner ID (*Account Settings → OwnerID*)
- **`Version`** — Your configured Application Version (e.g., `1.0.0`)

> **Tip:** Store credentials in environment variables rather than hardcoding them in source files:
>
> ```bash
> export EPICAUTH_APP_NAME="YourAppName"
> export EPICAUTH_OWNER_ID="YourOwnerId"
> export EPICAUTH_APP_VERSION="1.0.0"
>
> # For license authentication:
> export EPICAUTH_LICENSE="XXXX-XXXX-XXXX-XXXX"
>
> # Or for username/password login:
> export EPICAUTH_USERNAME="your_username"
> export EPICAUTH_PASSWORD="your_password"
> ```

---

## 3. Initialize the Client and Authenticate

Construct **one** `*epicauth.Client` with `epicauth.New(...)`, call `client.Init(ctx)` once at startup, and reuse that same instance for all subsequent calls:

```go
package main

import (
	"context"
	"errors"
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
		log.Fatalf("invalid config: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Initialize once at startup
	if err := client.Init(ctx); err != nil {
		var apiErr *epicauth.APIError
		if errors.Is(err, epicauth.ErrOutdatedVersion) && errors.As(err, &apiErr) && apiErr.DownloadURL != "" {
			log.Fatalf("update required: %s", apiErr.DownloadURL)
		}
		log.Fatalf("init failed: %v", err)
	}

	// 2. Authenticate using a license key
	if err := client.License(ctx, os.Getenv("EPICAUTH_LICENSE")); err != nil {
		log.Fatalf("license failed: %v", err)
	}

	// 3. Read an owned snapshot of user data
	if user, ok := client.UserData(); ok {
		fmt.Printf("Welcome, %s! (subscription: %s, expires: %d)\n",
			user.Username, user.Subscription, user.Expires)
	}

	// 4. Validate the active session
	valid, err := client.Check(ctx)
	if err != nil {
		log.Fatalf("check failed: %v", err)
	}
	fmt.Printf("Session valid: %v\n", valid)
}
```

### Username & Password Login (with Optional 2FA)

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

---

## Next Steps

- Learn how session state and concurrency work: [Session Lifecycle](session-lifecycle.md)
- Browse every method, option struct, and error type: [API Reference](api-reference.md)
