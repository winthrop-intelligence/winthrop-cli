package oauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/winthrop-intelligence/winthrop-cli/internal/config"
)

func TestTokenInfoReadsScopes(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "array", body: `{"resource_owner_id":1,"scope":["winad_read","offline_access"],"expires_in":7200}`},
		{name: "string", body: `{"scope":"winad_read offline_access"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/oauth/token/info" {
					t.Errorf("request = %s %s", r.Method, r.URL.Path)
				}
				if got := r.Header.Get("Authorization"); got != "Bearer access" {
					t.Errorf("Authorization = %q", got)
				}
				if got := r.Header.Get("Accept"); got != "application/json" {
					t.Errorf("Accept = %q", got)
				}
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()

			client := Client{Config: config.Config{AuthBaseURL: server.URL, ClientID: "client"}, HTTP: server.Client()}
			info, err := client.TokenInfo(context.Background(), "access")
			if err != nil {
				t.Fatal(err)
			}
			if want := []string{"winad_read", "offline_access"}; !slices.Equal(info.Scopes, want) {
				t.Fatalf("Scopes = %q, want %q", info.Scopes, want)
			}
		})
	}
}

func TestTokenInfoReportsFailures(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{name: "oauth error", status: http.StatusUnauthorized, body: `{"error":"invalid_token","error_description":"revoked"}`, want: "invalid_token: revoked"},
		{name: "http error", status: http.StatusNotFound, body: `not json`, want: "OAuth server returned HTTP 404"},
		{name: "not json", status: http.StatusOK, body: `<html>`, want: "decode OAuth response"},
		{name: "no scope", status: http.StatusOK, body: `{}`, want: "missing scope"},
		{name: "null scope", status: http.StatusOK, body: `{"scope":null}`, want: "missing scope"},
		{name: "empty array", status: http.StatusOK, body: `{"scope":[]}`, want: "missing scope"},
		{name: "empty string", status: http.StatusOK, body: `{"scope":""}`, want: "missing scope"},
		{name: "wrong type", status: http.StatusOK, body: `{"scope":1}`, want: "scope must be a string or an array of strings"},
		{name: "wrong item type", status: http.StatusOK, body: `{"scope":[1]}`, want: "scope must be a string or an array of strings"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()

			client := Client{Config: config.Config{AuthBaseURL: server.URL, ClientID: "client"}, HTTP: server.Client()}
			info, err := client.TokenInfo(context.Background(), "secret-access")
			if err == nil {
				t.Fatalf("info = %+v, want error", info)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %q, want %q", err, tt.want)
			}
			if strings.Contains(err.Error(), "secret-access") {
				t.Fatalf("error leaked access token: %q", err)
			}
		})
	}
}

func TestTokenInfoRequiresAccessToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request to %s", r.URL.Path)
	}))
	defer server.Close()

	client := Client{Config: config.Config{AuthBaseURL: server.URL, ClientID: "client"}, HTTP: server.Client()}
	if _, err := client.TokenInfo(context.Background(), ""); err == nil {
		t.Fatal("expected error")
	}
}

func TestRefreshIdentifiesInvalidGrant(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		want    bool
		message string
	}{
		{name: "with description", body: `{"error":"invalid_grant","error_description":"revoked"}`, want: true, message: "invalid_grant: revoked"},
		{name: "without description", body: `{"error":"invalid_grant"}`, want: true, message: "invalid_grant"},
		{name: "other error", body: `{"error":"invalid_client"}`, want: false, message: "invalid_client"},
		{name: "no error code", body: `invalid_grant`, want: false, message: "OAuth server returned HTTP 400"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()

			client := Client{Config: config.Config{AuthBaseURL: server.URL, ClientID: "client"}, HTTP: server.Client()}
			_, err := client.Refresh(context.Background(), "refresh")
			if err == nil {
				t.Fatal("expected error")
			}
			if got := errors.Is(err, ErrInvalidGrant); got != tt.want {
				t.Fatalf("errors.Is(%q, ErrInvalidGrant) = %t, want %t", err, got, tt.want)
			}
			if err.Error() != tt.message {
				t.Fatalf("error = %q, want %q", err, tt.message)
			}
		})
	}
}
