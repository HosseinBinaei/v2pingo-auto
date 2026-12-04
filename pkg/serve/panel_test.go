package serve

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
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

func testPoolSet(names ...string) *PoolSet {
	set := NewPoolSet()
	for _, name := range names {
		set.Add(name, &Pool{Name: name}, nil)
	}
	return set
}

func newTestPanel(t *testing.T) (http.Handler, *UserStore) {
	t.Helper()
	store := testStore("seed", "sp")
	cfg := PanelConfig{User: "admin", Pass: "panel-pass", Path: "s3cr3tpath", Port: 1080}
	return newPanelHandler(cfg, store, testPoolSet(PoolDefault, PoolNonUS, PoolDE)), store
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

// The create form asks for the pool, the account is bound to it and the panel
// reports it back; an unknown pool is refused.
func TestPanel_CreatesUserInChosenPool(t *testing.T) {
	h, store := newTestPanel(t)
	auth := "admin:panel-pass"

	rec := panelRequest(h, http.MethodPost, "/s3cr3tpath/api/users", auth, `{"name":"nu","pass":"nup","pool":"nonus"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create in the non-US pool = %d, want 201 (%s)", rec.Code, rec.Body.String())
	}
	u, ok := store.Authenticate("nu", "nup")
	if !ok || u.Pool != PoolNonUS {
		t.Fatalf("created user pool = %q (authenticated %v), want %q", u.Pool, ok, PoolNonUS)
	}

	// no pool in the request means the default pool
	if rec := panelRequest(h, http.MethodPost, "/s3cr3tpath/api/users", auth, `{"name":"du","pass":"dup"}`); rec.Code != http.StatusCreated {
		t.Fatalf("create in the default pool = %d (%s)", rec.Code, rec.Body.String())
	}
	if u, _ := store.Authenticate("du", "dup"); u.Pool != PoolDefault {
		t.Fatalf("default pool user = %q, want %q", u.Pool, PoolDefault)
	}

	if rec := panelRequest(h, http.MethodPost, "/s3cr3tpath/api/users", auth, `{"name":"x","pass":"p","pool":"mars"}`); rec.Code != http.StatusBadRequest {
		t.Fatal("an unknown pool must be rejected")
	}

	// the list carries the pool so the admin sees where each account connects
	rec = panelRequest(h, http.MethodGet, "/s3cr3tpath/api/users", auth, "")
	var users []UserView
	if err := json.Unmarshal(rec.Body.Bytes(), &users); err != nil {
		t.Fatalf("list is not JSON: %v", err)
	}
	found := false
	for _, v := range users {
		if v.Name == "nu" && v.Pool == PoolNonUS {
			found = true
		}
	}
	if !found {
		t.Fatalf("the list does not report the user's pool: %+v", users)
	}

	// and the page offers every pool the server serves
	page := panelRequest(h, http.MethodGet, "/s3cr3tpath", auth, "").Body.String()
	for _, want := range []string{`<select name="pool">`, `value="` + PoolDefault + `"`, `value="` + PoolNonUS + `"`, `value="` + PoolDE + `"`} {
		if !strings.Contains(page, want) {
			t.Fatalf("panel page is missing %q", want)
		}
	}
}

// An account created for the German pool stays in it and is reported as such,
// next to accounts of the other pools.
func TestPanel_CreatesUserInGermanPool(t *testing.T) {
	h, store := newTestPanel(t)
	auth := "admin:panel-pass"

	if rec := panelRequest(h, http.MethodPost, "/s3cr3tpath/api/users", auth, `{"name":"deu","pass":"dep","pool":"de"}`); rec.Code != http.StatusCreated {
		t.Fatalf("create in the German pool = %d, want 201 (%s)", rec.Code, rec.Body.String())
	}
	v, ok := store.Authenticate("deu", "dep")
	if !ok || v.Pool != PoolDE {
		t.Fatalf("created user pool = %q (authenticated %v), want %q", v.Pool, ok, PoolDE)
	}

	rec := panelRequest(h, http.MethodGet, "/s3cr3tpath/api/users", auth, "")
	var users []UserView
	if err := json.Unmarshal(rec.Body.Bytes(), &users); err != nil {
		t.Fatalf("list is not JSON: %v", err)
	}
	found := false
	for _, u := range users {
		if u.Name == "deu" {
			found = u.Pool == PoolDE
		}
	}
	if !found {
		t.Fatalf("the list does not report the German pool: %+v", users)
	}

	// the page names the pool in its table
	page := panelRequest(h, http.MethodGet, "/s3cr3tpath", auth, "").Body.String()
	if !strings.Contains(page, `"de":"Germany"`) {
		t.Fatalf("the panel does not label the German pool: %s", page)
	}
}

// The status section reports every served pool with its node count, which node
// is active and where each node exits, so the admin can see a pool working
// without a shell on the server.
func TestPanel_PoolStatus(t *testing.T) {
	store := testStore("seed", "sp")
	set := testPoolSet(PoolDefault)
	de := &Pool{Name: PoolDE}
	de.Replace([]*Node{
		{display: "vless 185.1.2.3:443", close: func() {}},
		{display: "trojan 5.6.7.8:443", close: func() {}, bad: true},
	}, 0)
	de.nodes[0].setExit(netip.MustParseAddr("185.1.2.3"))
	set.Add(PoolDE, de, nil)
	cfg := PanelConfig{User: "admin", Pass: "panel-pass", Path: "s3cr3tpath", Port: 1080}
	h := newPanelHandler(cfg, store, set)

	rec := panelRequest(h, http.MethodGet, "/s3cr3tpath/api/pools", "admin:panel-pass", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("pool status = %d, want 200", rec.Code)
	}
	var pools []PoolStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &pools); err != nil {
		t.Fatalf("pool status is not JSON: %v", err)
	}
	if len(pools) != 2 || pools[0].Name != PoolDefault || pools[1].Name != PoolDE {
		t.Fatalf("pools = %+v", pools)
	}
	german := pools[1]
	if german.Healthy != 1 || german.Total != 2 {
		t.Fatalf("german pool counts = %d/%d, want 1/2", german.Healthy, german.Total)
	}
	if german.Title != poolTitle(PoolDE) {
		t.Fatalf("title = %q", german.Title)
	}
	if len(german.Nodes) != 2 || !german.Nodes[0].Active || german.Nodes[0].Exit != "185.1.2.3" || !german.Nodes[1].Bad {
		t.Fatalf("german nodes = %+v", german.Nodes)
	}

	// the page carries the status section and its refresh loop
	page := panelRequest(h, http.MethodGet, "/s3cr3tpath", "admin:panel-pass", "").Body.String()
	for _, want := range []string{"Pool status", `id="pools"`, "/api/pools", "loadPools"} {
		if !strings.Contains(page, want) {
			t.Fatalf("panel page is missing %q", want)
		}
	}
}

// A pool this server does not serve is refused at creation time, so the admin
// never hands out credentials that cannot connect.
func TestPanel_RefusesUnservedPool(t *testing.T) {
	store := testStore("seed", "sp")
	cfg := PanelConfig{User: "admin", Pass: "panel-pass", Path: "s3cr3tpath", Port: 1080}
	h := newPanelHandler(cfg, store, testPoolSet(PoolDefault))

	rec := panelRequest(h, http.MethodPost, "/s3cr3tpath/api/users", "admin:panel-pass", `{"name":"nu","pass":"p","pool":"nonus"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unserved pool create = %d, want 400", rec.Code)
	}
	if _, ok := store.Authenticate("nu", "p"); ok {
		t.Fatal("the refused user must not exist")
	}
	page := panelRequest(h, http.MethodGet, "/s3cr3tpath", "admin:panel-pass", "").Body.String()
	if strings.Contains(page, `value="`+PoolNonUS+`"`) {
		t.Fatal("the form must not offer a pool the server does not serve")
	}
	if strings.Contains(page, `value="`+PoolDE+`"`) {
		t.Fatal("the form must not offer the German pool while it is not served")
	}
}
