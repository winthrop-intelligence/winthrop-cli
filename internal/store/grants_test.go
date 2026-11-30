package store

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/winthrop-intelligence/winthrop-cli/internal/config"
)

// countingStore counts grant record writes made to the mocked keyring.
type countingStore struct {
	KeyringStore
	writes int
}

func (s *countingStore) SaveGrants(account string, record string) error {
	s.writes++
	return s.KeyringStore.SaveGrants(account, record)
}

func grantConfig(clientID string) config.Config {
	return config.Config{AuthBaseURL: "https://auth.example.com", ClientID: clientID}
}

func grantOf(scopes ...string) Grant {
	return NewGrant("refresh", scopes)
}

// recorded is how a grant of the login holding "refresh" is stored.
func recorded(scopes string) string {
	return `{"scopes":` + scopes + `,"token":"` + TokenID("refresh") + `"}`
}

func TestGrantsAccountIsPerAuthServer(t *testing.T) {
	got := GrantsAccount(grantConfig("client"))
	if want := "grants:1ce18487e0b9bfefc8259d779bfe98742d3cb9bcb19af96d0cd63e1274b168a2"; got != want {
		t.Fatalf("GrantsAccount() = %q, want %q", got, want)
	}
	if other := GrantsAccount(grantConfig("other")); other != got {
		t.Fatalf("GrantsAccount() depends on the client ID: %q != %q", other, got)
	}
	if other := GrantsAccount(config.Config{AuthBaseURL: "https://other.example.com"}); other == got {
		t.Fatal("GrantsAccount() ignores the auth base URL")
	}
}

func TestLoadGrantsWithoutRecord(t *testing.T) {
	keyring.MockInit()

	grants, err := LoadGrants(NewKeyringStore(), grantConfig("client"))
	if err != nil {
		t.Fatal(err)
	}
	if grants == nil || len(grants) != 0 {
		t.Fatalf("grants = %#v, want empty", grants)
	}
}

func TestRecordGrantKeepsOtherClientsAndWritesOnlyChanges(t *testing.T) {
	keyring.MockInit()
	s := &countingStore{}

	steps := []struct {
		clientID   string
		token      string
		scopes     []string
		wantWrites int
	}{
		{clientID: "reader", scopes: []string{"read", "offline_access"}, wantWrites: 1},
		{clientID: "writer", scopes: []string{"write"}, wantWrites: 2},
		{clientID: "reader", scopes: []string{"offline_access", "read", "read", " "}, wantWrites: 2},
		{clientID: "writer", scopes: nil, wantWrites: 2},
		{clientID: "writer", scopes: []string{" "}, wantWrites: 2},
		{clientID: "reader", scopes: []string{"read"}, wantWrites: 3},
		{clientID: "reader", token: "rotated", scopes: []string{"read"}, wantWrites: 4},
		{clientID: "reader", token: "refresh", scopes: []string{"read"}, wantWrites: 5},
	}
	for _, step := range steps {
		token := step.token
		if token == "" {
			token = "refresh"
		}
		if err := RecordGrant(s, grantConfig(step.clientID), NewGrant(token, step.scopes)); err != nil {
			t.Fatal(err)
		}
		if s.writes != step.wantWrites {
			t.Fatalf("after %s %q: writes = %d, want %d", step.clientID, step.scopes, s.writes, step.wantWrites)
		}
	}

	grants, err := LoadGrants(s, grantConfig("reader"))
	if err != nil {
		t.Fatal(err)
	}
	want := Grants{"reader": grantOf("read"), "writer": grantOf("write")}
	if !reflect.DeepEqual(grants, want) {
		t.Fatalf("grants = %#v, want %#v", grants, want)
	}
	raw, err := keyring.Get(service, GrantsAccount(grantConfig("reader")))
	if err != nil {
		t.Fatal(err)
	}
	if wantRaw := `{"reader":` + recorded(`["read"]`) + `,"writer":` + recorded(`["write"]`) + `}`; raw != wantRaw {
		t.Fatalf("stored record = %q, want %q", raw, wantRaw)
	}
}

func TestRecordLoginGrant(t *testing.T) {
	other := `"other":` + recorded(`["read"]`)
	kept := `{` + other + `}`
	tests := []struct {
		name   string
		stored string
		scopes []string
		want   string
	}{
		{name: "no record", scopes: []string{"write", "read"}, want: `{"client":` + recorded(`["read","write"]`) + `}`},
		{name: "keeps other clients", stored: kept, scopes: []string{"write"}, want: `{"client":` + recorded(`["write"]`) + `,` + other + `}`},
		{name: "no scopes keeps the client listed", stored: `{"client":` + recorded(`["write"]`) + `,` + other + `}`, want: `{"client":` + recorded(`[]`) + `,` + other + `}`},
		{name: "replaces invalid JSON", stored: "not json", scopes: []string{"write"}, want: `{"client":` + recorded(`["write"]`) + `}`},
		{name: "replaces null", stored: "null", scopes: []string{"write"}, want: `{"client":` + recorded(`["write"]`) + `}`},
		{name: "replaces wrong shape", stored: `{"client":"write"}`, scopes: []string{"read"}, want: `{"client":` + recorded(`["read"]`) + `}`},
		{name: "replaces an invalid record without scopes", stored: "[]", want: `{"client":` + recorded(`[]`) + `}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keyring.MockInit()
			s := NewKeyringStore()
			cfg := grantConfig("client")
			if tt.stored != "" {
				if err := s.SaveGrants(GrantsAccount(cfg), tt.stored); err != nil {
					t.Fatal(err)
				}
			}

			if err := RecordLoginGrant(s, cfg, grantOf(tt.scopes...)); err != nil {
				t.Fatal(err)
			}

			got, err := s.GetGrants(GrantsAccount(cfg))
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("record = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRecordLoginGrantLeavesUnreadableRecordAlone(t *testing.T) {
	unavailable := errors.New("keychain locked")
	keyring.MockInitWithError(unavailable)
	t.Cleanup(keyring.MockInit)
	s := &countingStore{}

	err := RecordLoginGrant(s, grantConfig("client"), grantOf("read"))

	if !errors.Is(err, unavailable) {
		t.Fatalf("error = %v, want %v", err, unavailable)
	}
	if s.writes != 0 {
		t.Fatalf("writes = %d, want 0", s.writes)
	}
}

func TestListClientAddsOnlyAClientThatIsMissing(t *testing.T) {
	keyring.MockInit()
	s := &countingStore{}
	if err := RecordGrant(s, grantConfig("writer"), grantOf("write")); err != nil {
		t.Fatal(err)
	}

	for _, clientID := range []string{"writer", "reader", "reader"} {
		if err := ListClient(s, grantConfig(clientID)); err != nil {
			t.Fatal(err)
		}
	}

	if s.writes != 2 {
		t.Fatalf("writes = %d, want 2", s.writes)
	}
	grants, err := LoadGrants(s, grantConfig("reader"))
	if err != nil {
		t.Fatal(err)
	}
	want := Grants{"reader": {Scopes: []string{}}, "writer": grantOf("write")}
	if !reflect.DeepEqual(grants, want) {
		t.Fatalf("grants = %#v, want %#v", grants, want)
	}
}

func TestRemoveGrantDropsOnlyThatClient(t *testing.T) {
	keyring.MockInit()
	s := &countingStore{}
	for _, clientID := range []string{"reader", "writer"} {
		if err := RecordGrant(s, grantConfig(clientID), grantOf("read")); err != nil {
			t.Fatal(err)
		}
	}

	if err := RemoveGrant(s, grantConfig("unknown")); err != nil {
		t.Fatal(err)
	}
	if s.writes != 2 {
		t.Fatalf("writes = %d, want 2", s.writes)
	}
	if err := RemoveGrant(s, grantConfig("writer")); err != nil {
		t.Fatal(err)
	}
	grants, err := LoadGrants(s, grantConfig("reader"))
	if err != nil {
		t.Fatal(err)
	}
	if want := (Grants{"reader": grantOf("read")}); !reflect.DeepEqual(grants, want) {
		t.Fatalf("grants = %#v, want %#v", grants, want)
	}

	if err := RemoveGrant(s, grantConfig("reader")); err != nil {
		t.Fatal(err)
	}
	grants, err = LoadGrants(s, grantConfig("reader"))
	if err != nil {
		t.Fatal(err)
	}
	if len(grants) != 0 {
		t.Fatalf("grants = %#v, want empty", grants)
	}
}

func TestLoadGrantsKeepsEntriesWithoutScopes(t *testing.T) {
	keyring.MockInit()
	cfg := grantConfig("client")
	record := `{"none":{"scopes":[]},"null":null,"blank":{"scopes":[" ",null]},"client":{"scopes":["write","read"]}}`
	if err := NewKeyringStore().SaveGrants(GrantsAccount(cfg), record); err != nil {
		t.Fatal(err)
	}

	grants, err := LoadGrants(NewKeyringStore(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	empty := Grant{Scopes: []string{}}
	want := Grants{"none": empty, "null": empty, "blank": empty, "client": {Scopes: []string{"read", "write"}}}
	if !reflect.DeepEqual(grants, want) {
		t.Fatalf("grants = %#v, want %#v", grants, want)
	}
}

func TestGrantRecordThatCannotBeParsedIsLeftAlone(t *testing.T) {
	for _, record := range []string{"", "not json", "null", `["read"]`, `{"client":"read"}`, `{"client":["read"]}`, `{"client":{}} trailing`} {
		t.Run(record, func(t *testing.T) {
			keyring.MockInit()
			cfg := grantConfig("client")
			s := &countingStore{}
			if err := s.KeyringStore.SaveGrants(GrantsAccount(cfg), record); err != nil {
				t.Fatal(err)
			}

			_, loadErr := LoadGrants(s, cfg)
			recordErr := RecordGrant(s, cfg, grantOf("read"))
			removeErr := RemoveGrant(s, cfg)
			listErr := ListClient(s, cfg)
			for _, err := range []error{loadErr, recordErr, removeErr, listErr} {
				if err == nil {
					t.Fatalf("errors = %v, %v, %v, %v, want all set", loadErr, recordErr, removeErr, listErr)
				}
			}
			if s.writes != 0 {
				t.Fatalf("writes = %d, want 0", s.writes)
			}
			got, err := s.GetGrants(GrantsAccount(cfg))
			if err != nil {
				t.Fatal(err)
			}
			if got != record {
				t.Fatalf("record = %q, want %q", got, record)
			}
		})
	}
}

func TestGrantRecordThatCannotBeReadIsLeftAlone(t *testing.T) {
	locked := errors.New("keychain locked")
	keyring.MockInitWithError(locked)
	t.Cleanup(keyring.MockInit)
	cfg := grantConfig("client")
	s := &countingStore{}

	_, loadErr := LoadGrants(s, cfg)
	recordErr := RecordGrant(s, cfg, grantOf("read"))
	removeErr := RemoveGrant(s, cfg)
	listErr := ListClient(s, cfg)
	for _, err := range []error{loadErr, recordErr, removeErr, listErr} {
		if !errors.Is(err, locked) {
			t.Fatalf("error = %v, want %v", err, locked)
		}
	}
	if s.writes != 0 {
		t.Fatalf("writes = %d, want 0", s.writes)
	}
}

func TestGrantDescribesOnlyItsRefreshToken(t *testing.T) {
	grant := NewGrant("refresh", []string{"read"})
	if !grant.Describes("refresh") {
		t.Fatal("grant does not describe its own login")
	}
	if grant.Describes("rotated") || (Grant{}).Describes("refresh") {
		t.Fatal("grant describes another login")
	}
	if len(grant.Token) != tokenIDLength || strings.Contains(grant.Token, "refresh") {
		t.Fatalf("token ID = %q", grant.Token)
	}
}
