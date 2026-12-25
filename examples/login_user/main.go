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

	if err := client.Init(ctx); err != nil {
		log.Fatalf("init failed: %v", err)
	}

	err = client.Login(ctx, epicauth.LoginOptions{
		Username: os.Getenv("EPICAUTH_USERNAME"),
		Password: os.Getenv("EPICAUTH_PASSWORD"),
		Code:     os.Getenv("EPICAUTH_2FA_CODE"), // Optional 2FA code
	})
	if err != nil {
		log.Fatalf("login failed: %v", err)
	}

	if user, ok := client.UserData(); ok {
		fmt.Printf("Logged in as %s (subscription: %s)\n", user.Username, user.Subscription)
	}

	if stats, err := client.FetchStats(ctx); err == nil {
		fmt.Printf("App stats: users=%d online=%d keys=%d version=%s\n",
			stats.NumUsers, stats.OnlineUsers, stats.NumKeys, stats.AppVersion)
	}
}
