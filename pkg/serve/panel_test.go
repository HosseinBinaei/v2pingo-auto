package serve

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func panelRequest(h http.Handler, method, path, basicAuth, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if basicAuth != "" {
		req.SetBasicAuth(basicAuth[:strings.IndexByte(basicAuth, ':')], basicAuth[strings.IndexByte(basicAuth, ':')+1:])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func newTestPanel(t *testing.T) (http.Handler, *UserStore) {
	t.Helper()
	store := testStore("seed", "sp")
	cfg := PanelConfig{User: "admin", Pass: "panel-pass", Path: "s3cr3tpath", Port: 1080}
	return newPanelHandler(cfg, store), store
}

// Outside the secret path the panel does not exist at all — no hint, just 404.
func TestPanel_HiddenOutsideSecretPath(t *testing.T) {
	h, _ := newTestPanel(t)
	for _, path := range []string{"/", "/admin", "/s3cr3tpathX", "/s3cr3tpathX/api/users"} {
		rec := panelRequest(h, http.MethodGet, path, "", "")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", path, rec.Code)
		}
	}
}

func TestPanel_BasicAuth(t *testing.T) {
	h, _ := newTestPanel(t)
	if rec := panelRequest(h, http.MethodGet, "/s3cr3tpath", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated = %d, want 401", rec.Code)
	}
	rec := panelRequest(h, http.MethodGet, "/s3cr3tpath", "admin:wrong", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password = %d, want 401", rec.Code)
	}
	rec = panelRequest(h, http.MethodGet, "/s3cr3tpath", "wrong:panel-pass", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong username = %d, want 401", rec.Code)
	}
	rec = panelRequest(h, http.MethodGet, "/s3cr3tpath", "admin:panel-pass", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("correct auth = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "v2pingo panel") {
		t.Fatal("panel page not served")
	}
	// the bare path without the trailing slash serves the same page
	rec = panelRequest(h, http.MethodGet, "/s3cr3tpath/", "admin:panel-pass", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("trailing slash = %d, want 200", rec.Code)
	}
}

func TestPanel_CreateListDeleteUsers(t *testing.T) {
	h, store := newTestPanel(t)
	auth := "admin:panel-pass"

	// create
	rec := panelRequest(h, http.MethodPost, "/s3cr3tpath/api/users", auth, `{"name":"bob","pass":"bp"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d, want 201 (%s)", rec.Code, rec.Body.String())
	}
	// duplicated, invalid and oversized input rejected
	if rec := panelRequest(h, http.MethodPost, "/s3cr3tpath/api/users", auth, `{"name":"bob","pass":"x"}`); rec.Code != http.StatusBadRequest {
		t.Fatal("duplicate create must fail")
	}
	if rec := panelRequest(h, http.MethodPost, "/s3cr3tpath/api/users", auth, `{"name":"bad name!","pass":"x"}`); rec.Code != http.StatusBadRequest {
		t.Fatal("invalid name must fail")
	}
	// list shows the user with its password so clients can be configured
	rec = panelRequest(h, http.MethodGet, "/s3cr3tpath/api/users", auth, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d", rec.Code)
	}
	var users []UserView
	if err := json.Unmarshal(rec.Body.Bytes(), &users); err != nil {
		t.Fatalf("list is not JSON: %v", err)
	}
	if len(users) != 2 {
		t.Fatalf("expected 2 users, got %d", len(users))
	}
	// the user really exists for SOCKS auth
	if _, ok := store.Authenticate("bob", "bp"); !ok {
		t.Fatal("created user must authenticate")
	}

	// delete
	if rec := panelRequest(h, http.MethodDelete, "/s3cr3tpath/api/users/bob", auth, ""); rec.Code != http.StatusOK {
		t.Fatalf("delete = %d (%s)", rec.Code, rec.Body.String())
	}
	if _, ok := store.Authenticate("bob", "bp"); ok {
		t.Fatal("deleted user must not authenticate")
	}
	if rec := panelRequest(h, http.MethodDelete, "/s3cr3tpath/api/users/bob", auth, ""); rec.Code != http.StatusNotFound {
		t.Fatal("second delete must 404")
	}

	// unknown API route under the panel → 404
	if rec := panelRequest(h, http.MethodGet, "/s3cr3tpath/api/nope", auth, ""); rec.Code != http.StatusNotFound {
		t.Fatal("unknown api route must 404")
	}
}
