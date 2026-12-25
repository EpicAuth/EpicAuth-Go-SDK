package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	epicauth "github.com/EpicAuth/EpicAuth-Go-SDK"
)

func main() {
	// Construct one *epicauth.Client and share it safely across goroutines without an external mutex.
	client, err := epicauth.New(epicauth.Config{
		Name:    os.Getenv("EPICAUTH_APP_NAME"),
		OwnerID: os.Getenv("EPICAUTH_OWNER_ID"),
		Version: os.Getenv("EPICAUTH_APP_VERSION"),
	})
	if err != nil {
		log.Fatalf("configure epicauth: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := client.Init(ctx); err != nil {
		log.Fatalf("init failed: %v", err)
	}
	if err := client.License(ctx, os.Getenv("EPICAUTH_LICENSE")); err != nil {
		log.Fatalf("license failed: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		valid, err := client.Check(ctx)
		fmt.Printf("goroutine 1 - session valid=%v err=%v\n", valid, err)
	}()

	go func() {
		defer wg.Done()
		if user, ok := client.UserData(); ok {
			fmt.Printf("goroutine 2 - user=%s sub=%s\n", user.Username, user.Subscription)
		}
	}()

	wg.Wait()
}
