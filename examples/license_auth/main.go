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
		log.Fatalf("configure epicauth: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Initialize once at startup.
	if err := client.Init(ctx); err != nil {
		log.Fatalf("init failed: %v", err)
	}
	fmt.Println("Session initialized.")

	// 2. Authenticate with a license key on the same client instance.
	licenseKey := os.Getenv("EPICAUTH_LICENSE")
	if licenseKey == "" {
		log.Fatal("EPICAUTH_LICENSE environment variable is required")
	}
	if err := client.License(ctx, licenseKey); err != nil {
		log.Fatalf("license auth failed: %v", err)
	}

	if user, ok := client.UserData(); ok {
		fmt.Printf("Authenticated as %s (subscription: %s, hwid: %s, expires: %d)\n",
			user.Username, user.Subscription, user.HWID, user.Expires)
	}

	// 3. Validate the active session.
	valid, err := client.Check(ctx)
	if err != nil {
		log.Fatalf("session check failed: %v", err)
	}
	fmt.Printf("Session valid: %v\n", valid)
}
