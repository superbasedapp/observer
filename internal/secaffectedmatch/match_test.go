package secaffectedmatch_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secaffected"
	"github.com/marmutapp/superbased-observer/internal/secaffectedmatch"
	"github.com/marmutapp/superbased-observer/internal/secaffectedparse"
)

var (
	parserOnce sync.Once
	tsParser   *secaffectedparse.Parser
)

func parseFiles(t *testing.T, files map[string]string) []secaffectedmatch.File {
	t.Helper()
	parserOnce.Do(func() { tsParser = secaffectedparse.New() })
	if tsParser == nil {
		t.Fatal("parser did not start")
	}
	var out []secaffectedmatch.File
	for path, src := range files {
		lang, grammar, ok := secaffectedmatch.LangOf(path)
		if !ok {
			t.Fatalf("no language for %s", path)
		}
		res, err := tsParser.Parse(context.Background(), []byte(src), grammar, path)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		out = append(out, secaffectedmatch.File{Path: path, Lang: lang, Src: []byte(src), Parsed: res})
	}
	return out
}

func npm(pkg string, attrs ...string) secaffectedmatch.Target {
	t := secaffectedmatch.Target{Ecosystem: "npm", Package: pkg}
	for _, a := range attrs {
		t.Imports = append(t.Imports, secaffected.Import{Attribute: a, Modules: []string{pkg}})
	}
	return t
}

func pypi(pkg string, modules []string, attrs ...string) secaffectedmatch.Target {
	t := secaffectedmatch.Target{Ecosystem: "PyPI", Package: pkg}
	for _, a := range attrs {
		t.Imports = append(t.Imports, secaffected.Import{Attribute: a, Modules: modules})
	}
	return t
}

// TestFollowImports is one case per way an app reaches a listed function
// (or does not). want is "called file:line function", "no_call_found",
// "not_imported", with " tests only" when every use is in a test file.
func TestFollowImports(t *testing.T) {
	cases := []struct {
		name   string
		files  map[string]string
		target secaffectedmatch.Target
		want   string
	}{
		{
			"es named import",
			map[string]string{"app.js": "import { extract } from 'tar';\n\nextract({ file: 'a.tgz' });\n"},
			npm("tar", "extract"), "called app.js:3 tar.extract",
		},
		{
			"es renamed import",
			map[string]string{"app.ts": "import { extract as untar } from 'tar';\nexport function go() {\n  untar({});\n}\n"},
			npm("tar", "extract"), "called app.ts:3 tar.extract in go",
		},
		{
			"namespace import",
			map[string]string{"app.mjs": "import * as tar from 'tar';\ntar.extract({});\n"},
			npm("tar", "extract"), "called app.mjs:2 tar.extract",
		},
		{
			"default import of a CommonJS package",
			map[string]string{"app.js": "import tar from 'tar';\ntar.extract({});\n"},
			npm("tar", "extract"), "called app.js:2 tar.extract",
		},
		{
			"default export called",
			map[string]string{"app.js": "import marked from 'marked';\nconst html = marked(src);\n"},
			npm("marked", "default"), "called app.js:2 marked",
		},
		{
			"require",
			map[string]string{"app.js": "const tar = require('tar');\ntar.extract({});\n"},
			npm("tar", "extract"), "called app.js:2 tar.extract",
		},
		{
			"require with renamed destructuring",
			map[string]string{"app.js": "const { list, extract: ex } = require('tar');\nex({});\n"},
			npm("tar", "extract"), "called app.js:2 tar.extract",
		},
		{
			"require member",
			map[string]string{"app.cjs": "const ex = require('tar').extract;\nex({});\n"},
			npm("tar", "extract"), "called app.cjs:2 tar.extract",
		},
		{
			"require used in place",
			map[string]string{"app.js": "require('tar').extract({});\n"},
			npm("tar", "extract"), "called app.js:1 tar.extract",
		},
		{
			"typescript import equals require",
			map[string]string{"app.ts": "import tar = require('tar');\ntar.extract({});\n"},
			npm("tar", "extract"), "called app.ts:2 tar.extract",
		},
		{
			"method on an instance",
			map[string]string{"app.js": "import { Parser } from 'pkg';\nconst p = new Parser({});\np.parse(text);\n"},
			npm("pkg", "Parser.parse"), "called app.js:3 pkg.Parser.parse",
		},
		{
			"method on an instance made in place",
			map[string]string{"app.js": "const { Parser } = require('pkg');\nnew Parser().parse(text);\n"},
			npm("pkg", "Parser.parse"), "called app.js:2 pkg.Parser.parse",
		},
		{
			"method on this, set in a constructor",
			map[string]string{"app.ts": "import { Parser } from 'pkg';\nclass Svc {\n  constructor() { this.p = new Parser(); }\n  run(t) { return this.p.parse(t); }\n}\n"},
			npm("pkg", "Parser.parse"), "called app.ts:4 pkg.Parser.parse in run",
		},
		{
			"subclass calls the base method",
			map[string]string{"app.js": "import { Parser } from 'pkg';\nclass Mine extends Parser {\n  run(t) {\n    return this.parse(t);\n  }\n}\n"},
			npm("pkg", "Parser.parse"), "called app.js:4 pkg.Parser.parse in run",
		},
		{
			"instance of a subclass",
			map[string]string{"app.js": "import { Parser } from 'pkg';\nclass Mine extends Parser {}\nconst m = new Mine();\nm.parse(t);\n"},
			npm("pkg", "Parser.parse"), "called app.js:4 pkg.Parser.parse",
		},
		{
			"re-export inside the app",
			map[string]string{
				"src/lib.ts": "export { extract } from 'tar';\n",
				"src/app.ts": "import { extract } from './lib';\nextract({});\n",
			},
			npm("tar", "extract"), "called src/app.ts:2 tar.extract",
		},
		{
			"export star inside the app",
			map[string]string{
				"lib/index.js": "export * from 'tar';\n",
				"app.js":       "import * as t from './lib';\nt.extract({});\n",
			},
			npm("tar", "extract"), "called app.js:2 tar.extract",
		},
		{
			"imported then exported by name",
			map[string]string{
				"util.js": "import { extract as x } from 'tar';\nexport { x as unpack };\n",
				"app.js":  "import { unpack } from './util.js';\nunpack({});\n",
			},
			npm("tar", "extract"), "called app.js:2 tar.extract",
		},
		{
			"CommonJS whole-module re-export",
			map[string]string{
				"lib.js": "module.exports = require('tar');\n",
				"app.js": "const t = require('./lib');\nt.extract({});\n",
			},
			npm("tar", "extract"), "called app.js:2 tar.extract",
		},
		{
			"subpath module",
			map[string]string{"app.js": "import { useHref } from 'react-router/dom';\nuseHref('/');\n"},
			secaffectedmatch.Target{Ecosystem: "npm", Package: "react-router", Imports: []secaffected.Import{{Attribute: "useHref", Modules: []string{"react-router/dom"}}}},
			"called app.js:2 react-router/dom.useHref",
		},
		{
			"imported, other function called",
			map[string]string{"app.js": "import { list } from 'tar';\nlist({});\n"},
			npm("tar", "extract"), "no_call_found",
		},
		{
			"same name, not from the package",
			map[string]string{"app.js": "import { list } from 'tar';\nfunction extract() {}\nextract();\nlist();\n"},
			npm("tar", "extract"), "no_call_found",
		},
		{
			"same method name on another package",
			map[string]string{"app.js": "import { Parser } from 'other';\nimport 'pkg';\nnew Parser().parse(t);\n"},
			npm("pkg", "Parser.parse"), "no_call_found",
		},
		{
			"not imported",
			map[string]string{"app.js": "import x from 'other';\nx.extract();\n"},
			npm("tar", "extract"), "not_imported",
		},
		{
			"called only from tests",
			map[string]string{
				"src/app.js":              "import { list } from 'tar';\nlist();\n",
				"src/__tests__/a.test.js": "import { extract } from 'tar';\nextract({});\n",
			},
			npm("tar", "extract"), "called src/__tests__/a.test.js:2 tar.extract tests only",
		},
		{
			"imported only from tests",
			map[string]string{"tests/a.spec.ts": "import { list } from 'tar';\nlist();\n"},
			npm("tar", "extract"), "no_call_found tests only",
		},

		{
			"python module attribute",
			map[string]string{"app.py": "import yaml\n\ndef load_config(s):\n    return yaml.load(s)\n"},
			pypi("PyYAML", []string{"yaml"}, "load"), "called app.py:4 yaml.load in load_config",
		},
		{
			"python from import as",
			map[string]string{"app.py": "from yaml import load as yl\nyl(s)\n"},
			pypi("PyYAML", []string{"yaml"}, "load"), "called app.py:2 yaml.load",
		},
		{
			"python import as",
			map[string]string{"app.py": "import yaml as y\ny.load(s)\n"},
			pypi("PyYAML", []string{"yaml"}, "load"), "called app.py:2 yaml.load",
		},
		{
			"python star import",
			map[string]string{"app.py": "from yaml import *\nload(s)\n"},
			pypi("PyYAML", []string{"yaml"}, "load"), "called app.py:2 yaml.load",
		},
		{
			"python parenthesized multi-line import",
			map[string]string{"app.py": "from yaml import (\n    safe_load,\n    load as raw_load,\n)\nraw_load(s)\n"},
			pypi("PyYAML", []string{"yaml"}, "load"), "called app.py:5 yaml.load",
		},
		{
			"python dotted import",
			map[string]string{"app.py": "import pkg.parser\npkg.parser.Parser().parse(x)\n"},
			pypi("pkg", []string{"pkg", "pkg.parser"}, "Parser.parse"), "called app.py:2 pkg.parser.Parser.parse",
		},
		{
			"python instance",
			map[string]string{"app.py": "from pkg.parser import Parser\np = Parser()\np.parse(x)\n"},
			pypi("pkg", []string{"pkg", "pkg.parser"}, "Parser.parse"), "called app.py:3 pkg.parser.Parser.parse",
		},
		{
			"python instance on self",
			map[string]string{"app.py": "from pkg import Parser\nclass A:\n    def __init__(self):\n        self.p = Parser()\n    def go(self, x):\n        return self.p.parse(x)\n"},
			pypi("pkg", []string{"pkg"}, "Parser.parse"), "called app.py:6 pkg.Parser.parse in go",
		},
		{
			"python with as",
			map[string]string{"app.py": "import pkg\nwith pkg.Client(url) as c:\n    c.send(b)\n"},
			pypi("pkg", []string{"pkg"}, "Client.send"), "called app.py:3 pkg.Client.send",
		},
		{
			"python subclass self",
			map[string]string{"app.py": "from pkg import Parser\nclass Mine(Parser):\n    def go(self, x):\n        return self.parse(x)\n"},
			pypi("pkg", []string{"pkg"}, "Parser.parse"), "called app.py:4 pkg.Parser.parse in go",
		},
		{
			"python subclass super",
			map[string]string{"app.py": "import pkg\nclass Mine(pkg.Parser):\n    def parse(self, x):\n        return super().parse(x)\n"},
			pypi("pkg", []string{"pkg"}, "Parser.parse"), "called app.py:4 pkg.Parser.parse in parse",
		},
		{
			"python package re-export",
			map[string]string{
				"app/util/__init__.py": "from yaml import load\n",
				"app/main.py":          "from app.util import load\nload(s)\n",
			},
			pypi("PyYAML", []string{"yaml"}, "load"), "called app/main.py:2 yaml.load",
		},
		{
			"python relative import of a re-export",
			map[string]string{
				"app/helpers.py": "from yaml import load as l\n",
				"app/main.py":    "from .helpers import l\nl(x)\n",
			},
			pypi("PyYAML", []string{"yaml"}, "load"), "called app/main.py:2 yaml.load",
		},
		{
			"python alias of the function",
			map[string]string{"app.py": "import yaml\nf = yaml.load\nf(s)\n"},
			pypi("PyYAML", []string{"yaml"}, "load"), "called app.py:3 yaml.load",
		},
		{
			"python imported, other function called",
			map[string]string{"app.py": "import yaml\nyaml.safe_load(s)\n"},
			pypi("PyYAML", []string{"yaml"}, "load"), "no_call_found",
		},
		{
			"python same name, local function",
			map[string]string{"app.py": "import yaml\ndef load(s):\n    return s\nload(x)\n"},
			pypi("PyYAML", []string{"yaml"}, "load"), "no_call_found",
		},
		{
			"python not imported",
			map[string]string{"app.py": "import json\njson.load(f)\n"},
			pypi("PyYAML", []string{"yaml"}, "load"), "not_imported",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := describe(secaffectedmatch.NewProject(parseFiles(t, c.files)).Match(c.target, nil))
			if got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func describe(r secaffectedmatch.Result) string {
	s := string(r.Verdict)
	if r.Verdict == secaffectedmatch.Called {
		s = fmt.Sprintf("called %s:%d %s", r.Hit.File, r.Hit.Line, r.Hit.Function)
		if r.Hit.In != "" {
			s += " in " + r.Hit.In
		}
	}
	if r.TestsOnly {
		s += " tests only"
	}
	return strings.TrimSpace(s)
}

// TestScope keeps a finding to the files beside its manifest.
func TestScope(t *testing.T) {
	p := secaffectedmatch.NewProject(parseFiles(t, map[string]string{
		"web/app.js": "import { extract } from 'tar';\nextract({});\n",
		"api/app.js": "import { list } from 'tar';\nlist();\n",
	}))
	if got := describe(p.Match(npm("tar", "extract"), []string{"api"})); got != "no_call_found" {
		t.Errorf("api scope: got %q", got)
	}
	if got := describe(p.Match(npm("tar", "extract"), []string{"web"})); got != "called web/app.js:2 tar.extract" {
		t.Errorf("web scope: got %q", got)
	}
}
