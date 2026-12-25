# EpicAuth Go SDK — API Reference

Reference for `github.com/EpicAuth/EpicAuth-Go-SDK`. All network methods accept `context.Context` as their first parameter and are safe for concurrent use.

---

## Client Construction

### `epicauth.New(cfg Config, opts ...Option) (*Client, error)`

```go
client, err := epicauth.New(epicauth.Config{
	Name:    os.Getenv("EPICAUTH_APP_NAME"),    // required
	OwnerID: os.Getenv("EPICAUTH_OWNER_ID"),    // required
	Version: os.Getenv("EPICAUTH_APP_VERSION"), // required
},
	epicauth.WithTimeout(15 * time.Second), // optional functional options
)
```

Available functional options:

- `WithBaseURL(baseURL string)` — override API endpoint (default: `DefaultBaseURL`)
- `WithHashToCheck(hash string)` — binary SHA-256 hash verified on `Init`
- `WithTokenPath(path string)` — token file path read during `Init`
- `WithPublicKey(publicKeyHex string)` — override Ed25519 verification key (default: `DefaultPublicKey`)
- `WithHTTPClient(httpClient *http.Client)` — supply a custom HTTP client
- `WithTimeout(timeout time.Duration)` — set default HTTP client timeout (default: `15s`)

---

## Synchronous State & Config Getters

| Method | Signature | Description |
|---|---|---|
| `IsInitialized` | `IsInitialized() bool` | `true` if `Init` succeeded and a session is active. |
| `IsAuthenticated` | `IsAuthenticated() bool` | `true` if a user is currently authenticated. |
| `CheckInit` | `CheckInit() error` | Returns `nil` if initialized, or `ErrNotInitialized`. |
| `UserData` | `UserData() (UserData, bool)` | Owned snapshot copy of authenticated user metadata. |
| `AppData` | `AppData() (AppData, bool)` | Owned snapshot copy of cached application statistics. |
| `GetHWID` | `GetHWID() string` | Hardware fingerprint for the current machine. |
| `Name` | `Name() string` | Configured application name. |
| `OwnerID` | `OwnerID() string` | Configured owner ID. |
| `Version` | `Version() string` | Configured application version. |
| `BaseURL` | `BaseURL() string` | Configured API endpoint URL. |
| `String` | `String() string` | Safe summary string (redacts private session ID). |

---

## Network Methods

### Lifecycle & Authentication

| Method | Signature | Description |
|---|---|---|
| `Init` | `Init(ctx context.Context) error` | Initializes session once and caches `AppData` if returned. |
| `License` | `License(ctx context.Context, key string) error` | Authenticates with a license key and populates `UserData`. |
| `LicenseWithOptions` | `LicenseWithOptions(ctx context.Context, opts LicenseOptions) error` | License auth with optional 2FA `Code` and custom `HWID`. |
| `Login` | `Login(ctx context.Context, opts LoginOptions) error` | Authenticates username/password (and optional 2FA `Code`). |
| `Register` | `Register(ctx context.Context, opts RegisterOptions) error` | Registers a new account with a license key. |
| `Upgrade` | `Upgrade(ctx context.Context, opts UpgradeOptions) (string, error)` | Applies an unused license key to extend a user's subscription. |
| `Check` | `Check(ctx context.Context) (bool, error)` | Verifies that the active session is still valid. |
| `CheckBlacklist` | `CheckBlacklist(ctx context.Context) (bool, error)` | Returns `(false, nil)` if clean, or `(true, *APIError)` wrapping `ErrBlacklisted`. |
| `Logout` | `Logout(ctx context.Context) error` | Invalidates server session and clears local state. |
| `Ban` | `Ban(ctx context.Context) error` | Bans the currently authenticated user. |

### Variables, Files, Webhooks & Logging

| Method | Signature | Description |
|---|---|---|
| `Var` | `Var(ctx context.Context, name string) (string, error)` | Fetches a global dashboard variable. |
| `GetVar` | `GetVar(ctx context.Context, name string) (string, error)` | Fetches a user-scoped variable. |
| `SetVar` | `SetVar(ctx context.Context, name, value string) error` | Sets a user-scoped variable. |
| `File` | `File(ctx context.Context, fileID string) ([]byte, error)` | Downloads a protected binary file by ID. |
| `Webhook` | `Webhook(ctx context.Context, opts WebhookOptions) (string, error)` | Triggers a server-configured webhook. |
| `Log` | `Log(ctx context.Context, message string) error` | Sends an audit log message with the machine's username. |

### Stats, Chat, Account & 2FA

| Method | Signature | Description |
|---|---|---|
| `FetchStats` | `FetchStats(ctx context.Context) (AppData, error)` | Fetches and caches application statistics. |
| `FetchOnline` | `FetchOnline(ctx context.Context) (uint64, bool, error)` | Fetches the current count of online users. |
| `ChatGet` | `ChatGet(ctx context.Context, channel string) ([]ChatMessage, error)` | Reads messages from a chat channel. |
| `ChatSend` | `ChatSend(ctx context.Context, channel, message string) (bool, error)` | Sends a message to a chat channel. |
| `ChangeUsername` | `ChangeUsername(ctx context.Context, newUsername string) (bool, error)` | Updates the user's username on the server and in cached `UserData`. |
| `Enable2FA` | `Enable2FA(ctx context.Context, code string) (*TwoFactorData, error)` | Initiates (`""`) or confirms (non-empty `code`) 2FA enrollment. |
| `Disable2FA` | `Disable2FA(ctx context.Context, code string) error` | Disables 2FA using a valid verification code. |

---

## Errors

Use `errors.Is` with sentinel errors and `errors.As` with `*epicauth.APIError`:

- `ErrInvalidConfig`
- `ErrInvalidApplication`
- `ErrOutdatedVersion` (`*APIError.DownloadURL` may be populated)
- `ErrNotInitialized`
- `ErrAlreadyInitialized`
- `ErrMissingSignatureHeaders`
- `ErrClockDesync` (`*APIError.ClockDiff` populated)
- `ErrSignatureVerificationFailed`
- `ErrMissingSubscriptions`
- `ErrBlacklisted`
- `ErrAPI` (`*APIError.StatusCode`, `*APIError.Message`)
