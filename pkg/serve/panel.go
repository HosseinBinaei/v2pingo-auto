package serve

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
)

// PanelConfig is the admin login plus the secret URL segment the panel is
// mounted under. It lives in its own 0600 file so the panel URL and the
// admin credentials survive restarts.
type PanelConfig struct {
	User string `json:"user"`
	Pass string `json:"pass"`
	Path string `json:"path"`
	Port int    `json:"port"` // shown in the UI as the SOCKS endpoint
}

// loadPanelConfig reads the panel config, generating a random admin password
// and a random URL path on first start (or whenever fields are missing).
func loadPanelConfig(path string, port int) (PanelConfig, error) {
	cfg := PanelConfig{Port: port}
	if data, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(data, &cfg); err != nil {
			return cfg, fmt.Errorf("failed to parse panel config %s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return cfg, fmt.Errorf("failed to read panel config %s: %w", path, err)
	}
	changed := false
	if cfg.User == "" {
		cfg.User = "admin"
		changed = true
	}
	if cfg.Pass == "" {
		var err error
		if cfg.Pass, err = randomHex(16); err != nil {
			return cfg, err
		}
		changed = true
	}
	if cfg.Path == "" {
		var err error
		if cfg.Path, err = randomHex(12); err != nil {
			return cfg, err
		}
		changed = true
	}
	if changed {
		data, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return cfg, err
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return cfg, fmt.Errorf("failed to store panel config %s: %w", path, err)
		}
	}
	return cfg, nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// newPanelHandler builds the panel HTTP handler. Anything outside the secret
// path answers a plain 404 with no hint that the panel exists, and every
// request under the path requires the admin basic-auth pair. pools is the
// server's live pool set: the create form only offers the pools it holds and
// the status section reports each one's nodes and exit addresses.
func newPanelHandler(cfg PanelConfig, store *UserStore, pools *PoolSet) http.Handler {
	names := []string{PoolDefault}
	labels := make(map[string]string, 1)
	if pools != nil {
		names = pools.Names()
		for _, p := range names {
			labels[p] = poolShortLabel(p)
		}
	}
	return &panelHandler{cfg: cfg, store: store, pools: pools, names: names, labels: labels}
}

type panelHandler struct {
	cfg    PanelConfig
	store  *UserStore
	pools  *PoolSet
	names  []string          // pool names this server serves
	labels map[string]string // pool name → short label shown in the user table
}

func (h *panelHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	prefix := "/" + h.cfg.Path
	if r.URL.Path != prefix && !strings.HasPrefix(r.URL.Path, prefix+"/") {
		http.NotFound(w, r)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, prefix)
	if rest == "" || rest == "/" {
		// the bare secret path serves the panel page like the slash form
		rest = "/"
	}
	if !h.authorized(r) {
		w.Header().Set("WWW-Authenticate", `Basic realm="v2pingo panel", charset="UTF-8"`)
		http.Error(w, "401 unauthorized", http.StatusUnauthorized)
		return
	}

	switch {
	case rest == "/" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(panelHTML(h.cfg, h.names, h.labels)))
	case rest == "/api/users" && r.Method == http.MethodGet:
		writeJSON(w, h.store.List())
	case rest == "/api/pools" && r.Method == http.MethodGet:
		writeJSON(w, h.poolStatuses())
	case rest == "/api/users" && r.Method == http.MethodPost:
		var in struct{ Name, Pass, Pool string }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
			http.Error(w, "invalid JSON body", http.StatusBadRequest)
			return
		}
		pool, err := h.poolOrDefault(in.Pool)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := h.store.AddTo(strings.TrimSpace(in.Name), in.Pass, pool); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("created\n"))
	case strings.HasPrefix(rest, "/api/users/") && r.Method == http.MethodDelete:
		name := strings.Trim(strings.TrimPrefix(rest, "/api/users/"), "/")
		if name == "" {
			http.Error(w, "missing user name", http.StatusBadRequest)
			return
		}
		if err := h.store.Remove(name); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte("deleted\n"))
	default:
		http.NotFound(w, r)
	}
}

// poolOrDefault validates a requested pool against the pools this server
// serves; an empty value means the default pool.
func (h *panelHandler) poolOrDefault(name string) (string, error) {
	pool, err := ParsePoolName(name)
	if err != nil {
		return "", err
	}
	for _, available := range h.names {
		if available == pool {
			return pool, nil
		}
	}
	return "", fmt.Errorf("pool %q is not served by this server", pool)
}

// poolStatuses snapshots every served pool for the panel's status section.
func (h *panelHandler) poolStatuses() []PoolStatus {
	out := make([]PoolStatus, 0, len(h.names))
	if h.pools == nil {
		return out
	}
	for _, name := range h.names {
		pool, _, err := h.pools.Lookup(name)
		if err != nil || pool == nil {
			continue
		}
		out = append(out, pool.Status())
	}
	return out
}

// authorized compares the presented basic-auth pair with the admin pair.
func (h *panelHandler) authorized(r *http.Request) bool {
	name, pass, ok := r.BasicAuth()
	if !ok {
		return false
	}
	nameOK := subtle.ConstantTimeCompare([]byte(name), []byte(h.cfg.User)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(pass), []byte(h.cfg.Pass)) == 1
	return nameOK && passOK
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// panelHTML is the single-page admin UI: user table with live usage, create
// form (username, password and the pool the account is created for) and
// per-row delete. Plain HTML+JS, no dependencies.
func panelHTML(cfg PanelConfig, pools []string, labels map[string]string) string {
	var options strings.Builder
	for _, p := range pools {
		options.WriteString(`<option value="` + p + `">` + poolTitle(p) + `</option>`)
	}
	labelsJSON, err := json.Marshal(labels)
	if err != nil {
		labelsJSON = []byte("{}")
	}
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>v2pingo panel</title>
<style>
  :root { color-scheme: light dark; }
  body { font: 14px/1.5 system-ui, sans-serif; max-width: 720px; margin: 2rem auto; padding: 0 1rem; }
  h1 { font-size: 1.2rem; } h1 span { color: #888; font-weight: normal; }
  table { border-collapse: collapse; width: 100%; }
  th, td { text-align: left; padding: .35rem .5rem; border-bottom: 1px solid #4444; }
  th { color: #888; font-weight: 600; }
  td button { border: 1px solid #c33; background: none; color: #c33; border-radius: 4px; padding: .15rem .5rem; cursor: pointer; }
  form { display: flex; gap: .5rem; margin: 1rem 0; flex-wrap: wrap; }
  input, select { padding: .35rem .5rem; border: 1px solid #8886; border-radius: 4px; }
  input[name=name] { width: 10rem; } input[name=pass] { width: 12rem; }
  button.add { border: 1px solid #28a; background: #28a2; color: currentColor; border-radius: 4px; padding: .35rem .9rem; cursor: pointer; }
  .muted { color: #888; }
  code { background: #8882; padding: 0 .3rem; border-radius: 3px; }
  h2 { font-size: 1rem; margin: 1.4rem 0 .5rem; }
  .pools { display: grid; gap: .7rem; }
  .pool { border: 1px solid #8884; border-radius: 6px; padding: .5rem .7rem; }
  .poolhead { margin-bottom: .35rem; }
  .pool table th, .pool table td { padding: .18rem .4rem; font-size: 13px; }
  .pool tr.act td { font-weight: 600; }
  .pool tr.act td:first-child { color: #28a; }
  .bad { color: #c33; font-size: 12px; }
</style>
</head>
<body>
<h1>v2pingo panel <span>· SOCKS5 proxy admin</span></h1>
<p class="muted">SOCKS5 endpoint for clients: <code>this-server-ip:` + strconv.Itoa(cfg.Port) + `</code> — user/password auth, traffic counts update live.</p>
<p class="muted">Every account is created into one pool and its credentials connect only to that pool: <b>default</b> serves every healthy node, <b>non-US</b> serves only nodes whose exit IP is outside the United States, <b>Germany</b> only nodes whose exit IP is in Germany. The pools run side by side.</p>
<h2>Pool status</h2>
<div id="pools" class="pools"><p class="muted">loading…</p></div>
<h2>Proxy users</h2>
<table id="t">
  <thead><tr><th>User</th><th>Pool</th><th>Password</th><th>Uploaded</th><th>Downloaded</th><th>Total</th><th>Active</th><th>Created</th><th></th></tr></thead>
  <tbody></tbody>
</table>
<form id="f">
  <input name="name" placeholder="username" autocomplete="off" required>
  <input name="pass" placeholder="password" autocomplete="off" required>
  <select name="pool">` + options.String() + `</select>
  <button class="add" type="submit">Create proxy user</button>
</form>
<p class="muted" id="msg"></p>
<script>
const base = location.pathname.replace(/\/+$/, '');
const fmt = n => n > 1073741824 ? (n/1073741824).toFixed(2)+' GB'
        : n > 1048576 ? (n/1048576).toFixed(1)+' MB'
        : n > 1024 ? (n/1024).toFixed(0)+' KB' : n+' B';
const poolLabels = ` + string(labelsJSON) + `;
const poolName = p => poolLabels[p] || p || 'default';
const esc = s => String(s == null ? '' : s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
async function loadPools() {
  const r = await fetch(base + '/api/pools');
  if (!r.ok) return;
  const pools = await r.json();
  const box = document.getElementById('pools');
  box.innerHTML = '';
  for (const p of pools) {
    const nodes = p.nodes || [];
    const act = nodes.find(n => n.active);
    let head = '<div class="poolhead"><b>' + esc(p.title) + '</b>'
      + ' <span class="muted">· ' + p.healthy + ' / ' + p.total + ' node(s) healthy</span>';
    head += act
      ? ' <span class="muted">· active exit <code>' + esc(act.exit || 'not measured') + '</code></span>'
      : ' <span class="bad">· no live node yet</span>';
    head += '</div>';
    let rows = '';
    nodes.forEach((n, i) => {
      rows += '<tr' + (n.active ? ' class="act"' : '') + '><td>' + (i + 1) + '</td>'
        + '<td><code>' + esc(n.exit || 'not measured') + '</code></td>'
        + '<td class="muted">' + esc(n.display) + (n.bad ? ' <span class="bad">bad</span>' : '') + '</td></tr>';
    });
    box.innerHTML += '<div class="pool">' + head
      + '<table><thead><tr><th>#</th><th>Exit IP</th><th>Upstream node</th></tr></thead><tbody>'
      + (rows || '<tr><td colspan="3" class="muted">no live node yet — waiting for the results file</td></tr>')
      + '</tbody></table></div>';
  }
}
async function load() {
  const r = await fetch(base + '/api/users');
  if (!r.ok) return;
  const rows = await r.json();
  const tb = document.querySelector('#t tbody');
  tb.innerHTML = '';
  for (const u of rows) {
    const tr = document.createElement('tr');
    const total = u['in'] + u['out'];
    tr.innerHTML = '<td>' + u.name + '</td><td>' + poolName(u.pool) + '</td><td><code>' + u.pass + '</code></td>'
      + '<td>' + fmt(u['in']) + '</td><td>' + fmt(u['out']) + '</td>'
      + '<td><b>' + fmt(total) + '</b></td><td>' + u.active + '</td>'
      + '<td class="muted">' + (u.created || '').slice(0, 10) + '</td>'
      + '<td><button data-n="' + u.name + '">delete</button></td>';
    tb.appendChild(tr);
  }
  tb.querySelectorAll('button').forEach(b => b.onclick = async () => {
    if (!confirm('Delete proxy user ' + b.dataset.n + '? Its live connections drop immediately.')) return;
    await fetch(base + '/api/users/' + encodeURIComponent(b.dataset.n), { method: 'DELETE' });
    load();
  });
}
document.getElementById('f').onsubmit = async e => {
  e.preventDefault();
  const f = e.target;
  const r = await fetch(base + '/api/users', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({name: f.name.value.trim(), pass: f.pass.value, pool: f.pool.value}),
  });
  const m = document.getElementById('msg');
  if (r.ok) { f.reset(); m.textContent = ''; } else { m.textContent = await r.text(); }
  load();
};
load();
loadPools();
setInterval(() => { load(); loadPools(); }, 5000);
</script>
</body>
</html>`
}
