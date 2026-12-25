package epicauth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type signedTestServer struct {
	server    *httptest.Server
	pubKeyHex string
	privKey   ed25519.PrivateKey
}

func newSignedTestServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, form map[string]string) (string, bool)) *signedTestServer {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	pubHex := hex.EncodeToString(pub)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		form := make(map[string]string, len(r.Form))
		for k := range r.Form {
			form[k] = r.FormValue(k)
		}

		body, sign := handler(w, r, form)
		if sign {
			ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
			sig := ed25519.Sign(priv, []byte(ts+body))
			w.Header().Set("x-signature-timestamp", ts)
			w.Header().Set("x-signature-ed25519", hex.EncodeToString(sig))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))

	t.Cleanup(srv.Close)
	return &signedTestServer{
		server:    srv,
		pubKeyHex: pubHex,
		privKey:   priv,
	}
}

func TestNewValidation(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want bool
	}{
		{"missing all", Config{}, true},
		{"missing ownerID", Config{Name: "App", Version: "1.0.0"}, true},
		{"missing version", Config{Name: "App", OwnerID: "Owner"}, true},
		{"invalid baseURL", Config{Name: "App", OwnerID: "Owner", Version: "1.0.0", BaseURL: "://bad"}, true},
		{"valid minimal", Config{Name: "App", OwnerID: "Owner", Version: "1.0.0"}, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(tc.cfg)
			if tc.want {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				if !errors.Is(err, ErrInvalidConfig) {
					t.Fatalf("expected ErrInvalidConfig, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if c.BaseURL() != DefaultBaseURL {
				t.Fatalf("expected default baseURL %q, got %q", DefaultBaseURL, c.BaseURL())
			}
			if c.IsInitialized() || c.IsAuthenticated() {
				t.Fatalf("new client should not be initialized or authenticated")
			}
			if err := c.CheckInit(); !errors.Is(err, ErrNotInitialized) {
				t.Fatalf("expected ErrNotInitialized, got %v", err)
			}
		})
	}
}

func TestSessionLifecycleAndContinuity(t *testing.T) {
	const expectedSession = "sess_secret_987654321"
	var initCalls atomic.Int32

	ts := newSignedTestServer(t, func(w http.ResponseWriter, r *http.Request, form map[string]string) (string, bool) {
		switch form["type"] {
		case "init":
			initCalls.Add(1)
			return fmt.Sprintf(`{
				"success": true,
				"message": "Initialized",
				"sessionid": %q,
				"appinfo": {
					"numUsers": "150",
					"numOnlineUsers": "12",
					"numKeys": "300",
					"version": "1.0.0",
					"customerPanelLink": "https://epicauth.cc/panel"
				}
			}`, expectedSession), true

		case "license":
			if form["sessionid"] != expectedSession {
				return `{"success":false,"message":"Session is not validated"}`, true
			}
			if form["key"] != "KEY-VALID-123" {
				return `{"success":false,"message":"Invalid license key"}`, true
			}
			return `{
				"success": true,
				"message": "Logged in",
				"info": {
					"username": "alice",
					"ip": "127.0.0.1",
					"hwid": "HWID-TEST",
					"createdate": "1700000000",
					"lastlogin": 1700001000,
					"subscriptions": [
						{
							"subscription": "pro",
							"key": "KEY-VALID-123",
							"expiry": "1900000000",
							"timeleft": "86400",
							"level": "2"
						}
					]
				}
			}`, true

		case "var":
			if form["sessionid"] != expectedSession {
				return `{"success":false,"message":"Invalid session"}`, true
			}
			return fmt.Sprintf(`{"success":true,"message":"value_for_%s"}`, form["varid"]), true

		case "getvar":
			if form["sessionid"] != expectedSession {
				return `{"success":false,"message":"Invalid session"}`, true
			}
			return `{"success":true,"response":"dark"}`, true

		case "setvar":
			if form["sessionid"] != expectedSession || form["varid"] != "theme" || form["data"] != "dark" {
				return `{"success":false,"message":"bad setvar"}`, true
			}
			return `{"success":true,"message":"updated"}`, true

		case "check":
			if form["sessionid"] != expectedSession {
				return `{"success":false,"message":"Session expired"}`, true
			}
			return `{"success":true,"message":"Session is validated"}`, true

		case "file":
			// File endpoint is exempt from Ed25519 signature headers.
			if form["sessionid"] != expectedSession {
				return `{"success":false,"message":"Invalid session"}`, false
			}
			return `{"success":true,"contents":"hello-protected-file"}`, false

		case "fetchOnline":
			return `{"success":true,"users":"42"}`, true

		case "changeUsername":
			return `{"success":true,"message":"Username changed"}`, true

		case "logout":
			return `{"success":true,"message":"Logged out"}`, true

		default:
			return `{"success":false,"message":"unknown type"}`, true
		}
	})

	client, err := New(Config{
		Name:    "TestApp",
		OwnerID: "Owner12345",
		Version: "1.0.0",
	}, WithBaseURL(ts.server.URL), WithPublicKey(ts.pubKeyHex))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()

	// Session-bound calls before Init must fail immediately with ErrNotInitialized.
	if _, err := client.Check(ctx); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("expected ErrNotInitialized before Init, got %v", err)
	}

	// Init succeeds once and caches AppData.
	if err := client.Init(ctx); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if !client.IsInitialized() {
		t.Fatalf("expected IsInitialized() == true")
	}
	if strings.Contains(client.String(), expectedSession) {
		t.Fatalf("String() leaked private sessionID: %s", client.String())
	}

	appData, ok := client.AppData()
	if !ok || appData.NumUsers != 150 || appData.OnlineUsers != 12 || appData.NumKeys != 300 {
		t.Fatalf("unexpected AppData: %+v (ok=%v)", appData, ok)
	}

	// Second Init must return ErrAlreadyInitialized.
	if err := client.Init(ctx); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("expected ErrAlreadyInitialized on second Init, got %v", err)
	}
	if initCalls.Load() != 1 {
		t.Fatalf("expected 1 server init call, got %d", initCalls.Load())
	}

	// License auth populates UserData.
	if err := client.License(ctx, "KEY-VALID-123"); err != nil {
		t.Fatalf("License: %v", err)
	}
	if !client.IsAuthenticated() {
		t.Fatalf("expected IsAuthenticated() == true")
	}

	// Verify UserData returns an owned snapshot copy (mutating slice must not affect internal state).
	userSnap, ok := client.UserData()
	if !ok || userSnap.Username != "alice" || userSnap.Subscription != "pro" || userSnap.Expires != 1900000000 {
		t.Fatalf("unexpected UserData: %+v (ok=%v)", userSnap, ok)
	}
	userSnap.Username = "mutated"
	userSnap.Subscriptions[0].Subscription = "mutated"

	userSnap2, _ := client.UserData()
	if userSnap2.Username != "alice" || userSnap2.Subscriptions[0].Subscription != "pro" {
		t.Fatalf("internal UserData was mutated through snapshot: %+v", userSnap2)
	}

	// Session-bound calls reuse the encapsulated session ID.
	val, err := client.Var(ctx, "feature_flag")
	if err != nil || val != "value_for_feature_flag" {
		t.Fatalf("Var: got (%q, %v)", val, err)
	}
	if err := client.SetVar(ctx, "theme", "dark"); err != nil {
		t.Fatalf("SetVar: %v", err)
	}
	theme, err := client.GetVar(ctx, "theme")
	if err != nil || theme != "dark" {
		t.Fatalf("GetVar: got (%q, %v)", theme, err)
	}
	valid, err := client.Check(ctx)
	if err != nil || !valid {
		t.Fatalf("Check: got (%v, %v)", valid, err)
	}
	fileBytes, err := client.File(ctx, "asset_1")
	if err != nil || string(fileBytes) != "hello-protected-file" {
		t.Fatalf("File: got (%q, %v)", string(fileBytes), err)
	}
	online, hasOnline, err := client.FetchOnline(ctx)
	if err != nil || !hasOnline || online != 42 {
		t.Fatalf("FetchOnline: got (%d, %v, %v)", online, hasOnline, err)
	}
	changed, err := client.ChangeUsername(ctx, "alice_new")
	if err != nil || !changed {
		t.Fatalf("ChangeUsername: got (%v, %v)", changed, err)
	}
	if u, _ := client.UserData(); u.Username != "alice_new" {
		t.Fatalf("expected updated username alice_new, got %q", u.Username)
	}

	// Logout clears session state.
	if err := client.Logout(ctx); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if client.IsInitialized() || client.IsAuthenticated() {
		t.Fatalf("expected client to be cleared after Logout")
	}
	if _, err := client.Check(ctx); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("expected ErrNotInitialized after Logout, got %v", err)
	}
}

func TestConcurrentAccessAndInitSerialization(t *testing.T) {
	var initCount atomic.Int32

	ts := newSignedTestServer(t, func(w http.ResponseWriter, r *http.Request, form map[string]string) (string, bool) {
		switch form["type"] {
		case "init":
			initCount.Add(1)
			time.Sleep(15 * time.Millisecond)
			return `{"success":true,"sessionid":"sess_concurrent"}`, true
		case "license":
			return `{
				"success": true,
				"info": {
					"username": "worker",
					"ip": "127.0.0.1",
					"subscriptions": [{"subscription":"default","key":"K","expiry":"1900000000","timeleft":100,"level":"1"}]
				}
			}`, true
		case "var":
			return `{"success":true,"message":"ok"}`, true
		case "check":
			return `{"success":true,"message":"valid"}`, true
		default:
			return `{"success":true}`, true
		}
	})

	client, err := New(Config{
		Name:    "ConcurrentApp",
		OwnerID: "Owner12345",
		Version: "1.0.0",
	}, WithBaseURL(ts.server.URL), WithPublicKey(ts.pubKeyHex))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()

	// Race 10 concurrent Init() calls: exactly 1 must succeed and 9 must get ErrAlreadyInitialized.
	const initWorkers = 10
	var initSuccess, initAlready atomic.Int32
	var initWG sync.WaitGroup
	initWG.Add(initWorkers)
	for i := 0; i < initWorkers; i++ {
		go func() {
			defer initWG.Done()
			err := client.Init(ctx)
			if err == nil {
				initSuccess.Add(1)
			} else if errors.Is(err, ErrAlreadyInitialized) {
				initAlready.Add(1)
			} else {
				t.Errorf("unexpected Init error: %v", err)
			}
		}()
	}
	initWG.Wait()

	if initSuccess.Load() != 1 || initAlready.Load() != initWorkers-1 || initCount.Load() != 1 {
		t.Fatalf("unexpected concurrent Init counts: success=%d already=%d serverCalls=%d",
			initSuccess.Load(), initAlready.Load(), initCount.Load())
	}

	if err := client.License(ctx, "K"); err != nil {
		t.Fatalf("License: %v", err)
	}

	// Hammer concurrent reads and network requests across 20 goroutines (validated with -race).
	const workers = 20
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(id int) {
			defer wg.Done()
			if _, err := client.Var(ctx, fmt.Sprintf("k%d", id)); err != nil {
				t.Errorf("Var: %v", err)
			}
			if ok, err := client.Check(ctx); err != nil || !ok {
				t.Errorf("Check: (%v, %v)", ok, err)
			}
			if u, ok := client.UserData(); !ok || u.Username != "worker" {
				t.Errorf("UserData: (%+v, %v)", u, ok)
			}
			_ = client.String()
			_ = client.IsInitialized()
			_ = client.IsAuthenticated()
		}(i)
	}
	wg.Wait()
}

func TestErrorHandlingAndSecurityChecks(t *testing.T) {
	ctx := context.Background()

	t.Run("invalid application", func(t *testing.T) {
		ts := newSignedTestServer(t, func(w http.ResponseWriter, r *http.Request, form map[string]string) (string, bool) {
			return "EpicAuth_Invalid", false
		})
		c, _ := New(Config{Name: "A", OwnerID: "O", Version: "1"}, WithBaseURL(ts.server.URL), WithPublicKey(ts.pubKeyHex))
		if err := c.Init(ctx); !errors.Is(err, ErrInvalidApplication) {
			t.Fatalf("expected ErrInvalidApplication, got %v", err)
		}
	})

	t.Run("outdated version with download url", func(t *testing.T) {
		ts := newSignedTestServer(t, func(w http.ResponseWriter, r *http.Request, form map[string]string) (string, bool) {
			return `{"success":false,"message":"invalidver","download":"https://example.com/update.exe"}`, true
		})
		c, _ := New(Config{Name: "A", OwnerID: "O", Version: "1"}, WithBaseURL(ts.server.URL), WithPublicKey(ts.pubKeyHex))
		err := c.Init(ctx)
		if !errors.Is(err, ErrOutdatedVersion) {
			t.Fatalf("expected ErrOutdatedVersion, got %v", err)
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.DownloadURL != "https://example.com/update.exe" {
			t.Fatalf("expected APIError with DownloadURL, got %+v", apiErr)
		}
	})

	t.Run("missing signature headers", func(t *testing.T) {
		ts := newSignedTestServer(t, func(w http.ResponseWriter, r *http.Request, form map[string]string) (string, bool) {
			return `{"success":true,"sessionid":"s1"}`, false
		})
		c, _ := New(Config{Name: "A", OwnerID: "O", Version: "1"}, WithBaseURL(ts.server.URL), WithPublicKey(ts.pubKeyHex))
		if err := c.Init(ctx); !errors.Is(err, ErrMissingSignatureHeaders) {
			t.Fatalf("expected ErrMissingSignatureHeaders, got %v", err)
		}
	})

	t.Run("tampered signature", func(t *testing.T) {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		ts := newSignedTestServer(t, func(w http.ResponseWriter, r *http.Request, form map[string]string) (string, bool) {
			// Signed with ts.privKey, verified with a different pub key!
			return `{"success":true,"sessionid":"s1"}`, true
		})
		c, _ := New(Config{Name: "A", OwnerID: "O", Version: "1"}, WithBaseURL(ts.server.URL), WithPublicKey(hex.EncodeToString(pub)))
		if err := c.Init(ctx); !errors.Is(err, ErrSignatureVerificationFailed) {
			t.Fatalf("expected ErrSignatureVerificationFailed, got %v", err)
		}
	})

	t.Run("clock desync", func(t *testing.T) {
		ts := newSignedTestServer(t, func(w http.ResponseWriter, r *http.Request, form map[string]string) (string, bool) {
			return `{"success":true,"sessionid":"s1"}`, true
		})
		c, _ := New(Config{Name: "A", OwnerID: "O", Version: "1"}, WithBaseURL(ts.server.URL), WithPublicKey(ts.pubKeyHex))
		// Shift client clock 60 seconds behind server.
		c.nowFunc = func() time.Time { return time.Now().Add(-60 * time.Second) }

		err := c.Init(ctx)
		if !errors.Is(err, ErrClockDesync) {
			t.Fatalf("expected ErrClockDesync, got %v", err)
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.ClockDiff < 55 {
			t.Fatalf("expected APIError with ClockDiff >= 55, got %+v", apiErr)
		}
	})

	t.Run("http 500 error", func(t *testing.T) {
		ts := newSignedTestServer(t, func(w http.ResponseWriter, r *http.Request, form map[string]string) (string, bool) {
			w.WriteHeader(http.StatusInternalServerError)
			return "internal error", false
		})
		c, _ := New(Config{Name: "A", OwnerID: "O", Version: "1"}, WithBaseURL(ts.server.URL), WithPublicKey(ts.pubKeyHex))
		err := c.Init(ctx)
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusInternalServerError {
			t.Fatalf("expected APIError with StatusCode 500, got %v", err)
		}
	})

	t.Run("expired session on check", func(t *testing.T) {
		ts := newSignedTestServer(t, func(w http.ResponseWriter, r *http.Request, form map[string]string) (string, bool) {
			if form["type"] == "init" {
				return `{"success":true,"sessionid":"s1"}`, true
			}
			return `{"success":false,"message":"Session is not validated"}`, true
		})
		c, _ := New(Config{Name: "A", OwnerID: "O", Version: "1"}, WithBaseURL(ts.server.URL), WithPublicKey(ts.pubKeyHex))
		if err := c.Init(ctx); err != nil {
			t.Fatalf("Init: %v", err)
		}
		ok, err := c.Check(ctx)
		if ok || !errors.Is(err, ErrAPI) {
			t.Fatalf("expected (false, ErrAPI), got (%v, %v)", ok, err)
		}
	})

	t.Run("blacklist check", func(t *testing.T) {
		blacklisted := false
		ts := newSignedTestServer(t, func(w http.ResponseWriter, r *http.Request, form map[string]string) (string, bool) {
			if form["type"] == "init" {
				return `{"success":true,"sessionid":"s1"}`, true
			}
			if blacklisted {
				return `{"success":true,"message":"Client is blacklisted"}`, true
			}
			return `{"success":false,"message":"Client is not blacklisted"}`, true
		})
		c, _ := New(Config{Name: "A", OwnerID: "O", Version: "1"}, WithBaseURL(ts.server.URL), WithPublicKey(ts.pubKeyHex))
		_ = c.Init(ctx)

		isBL, err := c.CheckBlacklist(ctx)
		if isBL || err != nil {
			t.Fatalf("expected clean (false, nil), got (%v, %v)", isBL, err)
		}

		blacklisted = true
		isBL, err = c.CheckBlacklist(ctx)
		if !isBL || !errors.Is(err, ErrBlacklisted) {
			t.Fatalf("expected (true, ErrBlacklisted), got (%v, %v)", isBL, err)
		}
	})
}

func TestFlexibleJSONDeserialization(t *testing.T) {
	// Real-world EpicAuth response with "N/A" stats and camelCase appInfo.
	raw := `{
		"success": true,
		"sessionid": "sess_live",
		"appInfo": {
			"numUsers": "N/A",
			"numOnlineUsers": "N/A",
			"numKeys": "N/A",
			"version": "1.0",
			"customerPanelLink": "https://epicauth.cc/panel"
		}
	}`
	var parsed rawAPIResponse
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !parsed.isSuccess() || parsed.appInfo() == nil {
		t.Fatalf("expected success and appInfo")
	}
	ad := parsed.appInfo().toAppData()
	if ad.NumUsers != 0 || ad.OnlineUsers != 0 || ad.NumKeys != 0 || ad.AppVersion != "1.0" {
		t.Fatalf("unexpected AppData: %+v", ad)
	}

	// Server typo "sucess": false
	typo := `{"sucess":false,"message":"OwnerID should be 10 characters long."}`
	var typoParsed rawAPIResponse
	if err := json.Unmarshal([]byte(typo), &typoParsed); err != nil {
		t.Fatalf("unmarshal typo: %v", err)
	}
	if typoParsed.isSuccess() || typoParsed.Message != "OwnerID should be 10 characters long." {
		t.Fatalf("unexpected typo response: %+v", typoParsed)
	}
}

func TestHWIDAndSHA256(t *testing.T) {
	hwid := GetHWID()
	if len(hwid) < 10 {
		t.Fatalf("expected non-empty HWID >= 10 chars, got %q", hwid)
	}

	got := sha256Hex([]byte("hello"))
	want := "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
	if got != want {
		t.Fatalf("sha256Hex: got %q, want %q", got, want)
	}
}
