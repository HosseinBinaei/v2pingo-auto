package serve

import "testing"

func TestParsePoolName(t *testing.T) {
	for in, want := range map[string]string{
		"":          PoolDefault,
		"default":   PoolDefault,
		" Default ": PoolDefault,
		"nonus":     PoolNonUS,
		"non-us":    PoolNonUS,
		"NON_US":    PoolNonUS,
		"de":        PoolDE,
		" DE ":      PoolDE,
		"Germany":   PoolDE,
	} {
		got, err := ParsePoolName(in)
		if err != nil || got != want {
			t.Fatalf("ParsePoolName(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParsePoolName("mars"); err == nil {
		t.Fatal("an unknown pool name must fail")
	}
}

func TestPoolSet_Lookup(t *testing.T) {
	def := &Pool{Name: PoolDefault}
	set := NewPoolSet()
	set.Add(PoolDefault, def, nil)

	pool, selector, err := set.Lookup("")
	if err != nil || pool != def || selector != nil {
		t.Fatalf("default lookup = %v, %v, %v", pool, selector, err)
	}
	// a pool this server does not serve must never resolve to another one
	if _, _, err := set.Lookup(PoolNonUS); err == nil {
		t.Fatal("an unconfigured pool must not resolve")
	}
	if _, _, err := set.Lookup("mars"); err == nil {
		t.Fatal("an unknown pool must not resolve")
	}
	if names := set.Names(); len(names) != 1 || names[0] != PoolDefault {
		t.Fatalf("names = %v", names)
	}

	nonUS := &Pool{Name: PoolNonUS}
	set.Add(PoolNonUS, nonUS, nil)
	if pool, _, err := set.Lookup("non-us"); err != nil || pool != nonUS {
		t.Fatalf("non-US lookup = %v, %v", pool, err)
	}
	if names := set.Names(); len(names) != 2 || names[1] != PoolNonUS {
		t.Fatalf("names = %v", names)
	}

	dePool := &Pool{Name: PoolDE}
	set.Add(PoolDE, dePool, nil)
	if pool, _, err := set.Lookup("germany"); err != nil || pool != dePool {
		t.Fatalf("German pool lookup = %v, %v", pool, err)
	}
	if names := set.Names(); len(names) != 3 || names[2] != PoolDE {
		t.Fatalf("names = %v", names)
	}
}

// A pool the server does not serve is refused instead of falling back to
// another one, which is what keeps each pool's country guarantee.
func TestPoolSet_RefusesUnconfiguredGermanPool(t *testing.T) {
	set := NewPoolSet()
	set.Add(PoolDefault, &Pool{Name: PoolDefault}, nil)
	set.Add(PoolNonUS, &Pool{Name: PoolNonUS}, nil)
	if _, _, err := set.Lookup(PoolDE); err == nil {
		t.Fatal("an unconfigured German pool must not resolve")
	}
}
