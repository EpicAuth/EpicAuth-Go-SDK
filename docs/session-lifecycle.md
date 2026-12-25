# Session Lifecycle & Concurrency

The EpicAuth backend binds every authenticated request (`License`, `Login`, `Var`, `GetVar`, `SetVar`, `File`, `Check`, `Logout`, etc.) to a server-issued `sessionid` created during `Init(ctx)`.

The Go SDK encapsulates this state privately inside `*epicauth.Client` so callers never extract, store, or pass `sessionid` manually.

---

## 1. How State Lives Inside `*Client`

Internally, `epicauth.Client` holds:

- Immutable configuration (`name`, `ownerID`, `version`, `baseURL`, `publicKey`, `*http.Client`).
- Private session state protected by `sync.RWMutex`:
  - `sessionID string` (never exposed in getters or `String()` output)
  - `initialized bool`
  - `userData *UserData`
  - `appData *AppData`
- A dedicated `lifecycleMu sync.Mutex` that serializes `Init(ctx)` and `Logout(ctx)` transitions.

Because `sessionID` is private and attached automatically by every session-bound method:

- Calling any session-bound method before `client.Init(ctx)` immediately returns `epicauth.ErrNotInitialized` without making a network request.
- Calling `client.Init(ctx)` a second time (even concurrently from multiple goroutines) returns `epicauth.ErrAlreadyInitialized` without creating duplicate sessions.
- Calling `client.Logout(ctx)` invalidates the server session and clears `sessionID`, `userData`, and `initialized`.

---

## 2. Single-Instance Rule

```text
epicauth.New(cfg)                   ──► Uninitialized *Client
        │
        ▼
client.Init(ctx)                    ──► Acquires & stores private sessionID
        │
        ▼
client.License / Login / Register   ──► Binds HWID & populates UserData()
        │
        ▼
client.Var / File / Check / ...     ──► Reuses encapsulated sessionID
        │
        ▼
client.Logout(ctx)                  ──► Invalidates session & resets state
```

**Do NOT construct a new `*epicauth.Client` inside helper functions, HTTP handlers, or goroutines:**
- Each `*Client` maintains its own independent state (there are no package-level globals).
- A fresh `*Client` has no session ID and returns `ErrNotInitialized` unless re-initialized, which creates duplicate server sessions and risks rate-limiting.

---

## 3. Goroutine Safety & Owned Snapshot Getters

`*epicauth.Client` is safe for concurrent use across goroutines without an external `sync.Mutex`:

- The internal `sync.RWMutex` is held only briefly in memory to read or update fields — never across network I/O.
- `client.UserData()` and `client.AppData()` return **owned value copies** (including a cloned `Subscriptions` slice), so callers can freely read or modify returned structs without causing data races.

```go
var wg sync.WaitGroup
wg.Add(2)

go func() {
	defer wg.Done()
	_, _ = client.Check(ctx)
}()

go func() {
	defer wg.Done()
	if user, ok := client.UserData(); ok {
		fmt.Println("Active user:", user.Username)
	}
}()

wg.Wait()
```
