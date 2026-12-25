// Package epicauth is the official Go SDK for EpicAuth (https://epicauth.cc),
// providing licensing, user authentication, hardware ID (HWID) locking,
// remote variables, protected files, webhooks, and Ed25519-verified sessions
// with zero third-party dependencies.
//
// # Single-Instance Session Lifecycle
//
// A [Client] encapsulates its server-side session state (including the private
// session ID, authenticated user metadata, and cached application stats).
// Construct a [Client] once via [New], call [Client.Init] once at startup,
// and reuse that same *Client for all subsequent operations:
//
//	client, err := epicauth.New(epicauth.Config{
//		Name:    os.Getenv("EPICAUTH_APP_NAME"),
//		OwnerID: os.Getenv("EPICAUTH_OWNER_ID"),
//		Version: os.Getenv("EPICAUTH_APP_VERSION"),
//	})
//	if err != nil {
//		log.Fatal(err)
//	}
//
//	ctx := context.Background()
//	if err := client.Init(ctx); err != nil {
//		log.Fatal(err)
//	}
//	if err := client.License(ctx, os.Getenv("EPICAUTH_LICENSE")); err != nil {
//		log.Fatal(err)
//	}
//
//	if user, ok := client.UserData(); ok {
//		fmt.Printf("Authenticated as %s (%s)\n", user.Username, user.Subscription)
//	}
//
// # Concurrency Safety
//
// [*Client] is safe for concurrent use by multiple goroutines without external
// locking. Internal state is guarded by a sync.RWMutex, lifecycle transitions
// ([Client.Init] and [Client.Logout]) are serialized internally, and state
// getters ([Client.UserData], [Client.AppData]) return owned value snapshots.
package epicauth
