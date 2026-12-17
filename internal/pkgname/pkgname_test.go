package pkgname

import "testing"

// TestCanon is one case per registry rule, plus the exact ecosystems.
func TestCanon(t *testing.T) {
	t.Parallel()
	cases := []struct{ eco, name, want string }{
		{"PyPI", "Jinja2", "jinja2"},
		{"PyPI", "PyYAML", "pyyaml"},
		{"PyPI", "zope.interface", "zope-interface"},
		{"PyPI", "Foo__Bar-._baz", "foo-bar-baz"},
		{"NuGet", "Newtonsoft.Json", "newtonsoft.json"},
		{"Packagist", "Symfony/Console", "symfony/console"},
		{"crates.io", "Serde_JSON", "serde-json"},
		{"Pub", "HTTP", "http"},
		{"Hex", "Plug", "plug"},
		{"npm", "JSONStream", "JSONStream"},
		{"Go", "github.com/BurntSushi/toml", "github.com/BurntSushi/toml"},
		{"Maven", "org.Apache:Commons", "org.Apache:Commons"},
		{"Ubuntu:26.04:LTS", "Python3.14", "Python3.14"},
		{"", "Jinja2", "Jinja2"},
	}
	for _, c := range cases {
		if got := Canon(c.eco, c.name); got != c.want {
			t.Errorf("Canon(%q, %q) = %q, want %q", c.eco, c.name, got, c.want)
		}
	}
}
