package secassess

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

// box_app.go guesses how the app scan starts the project's app and which port it
// listens on, from the project's own files, so the plan can offer both as editable
// defaults. Pure: the caller reads the files named in BoxAppFiles (each capped at
// BoxAppFileMax) and says which of BoxAppMarkers exist; nothing here reads a file, and
// no file that may carry a secret (.env and the like) is ever named. The guess is a
// suggestion the person sees and may change before the run, never a rule.

// BoxAppFiles are the project-relative files whose contents the guess reads.
var BoxAppFiles = []string{
	"Procfile", "package.json", "pyproject.toml", "requirements.txt", "main.go",
	"vite.config.ts", "vite.config.js", "vite.config.mjs", "vite.config.mts",
	"Dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml",
}

// BoxAppMarkers are the project-relative files whose presence alone the guess reads.
var BoxAppMarkers = []string{
	"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock",
	"manage.py", "app.py", "main.py", "wsgi.py",
}

// BoxAppFileMax is the most bytes of one file the guess accepts; a larger file is
// left out.
const BoxAppFileMax = 256 << 10

// BoxAppInput is what the guess reads: the contents of the files of BoxAppFiles that
// exist, and which markers exist.
type BoxAppInput struct {
	Files   map[string]string
	Present map[string]bool
}

// BoxAppGuess is the suggested start command and port, and where they came from in
// words ("" Start or 0 Port: not found).
type BoxAppGuess struct {
	Start string `json:"start,omitempty"`
	Port  int    `json:"port,omitempty"`
	From  string `json:"from,omitempty"`
	// soft is the usual port of what the command runs, used only when no file
	// names one.
	soft int
}

// boxAppFramework is one row of the framework table: a command that matches re runs a
// server on port unless it names its own; args, when set, are added to a package
// script so the server listens on 127.0.0.1 at the port ({port}), where the app scan
// looks for it.
type boxAppFramework struct {
	name string
	re   *regexp.Regexp
	port int
	args string
	// soft: port is only the usual one, used when no file names a port.
	soft bool
}

// boxHostPort are the flags that put a server on 127.0.0.1 at the port.
const boxHostPort = "--host 127.0.0.1 --port {port}"

// boxAppFrameworks is THE framework table, walked top-down; the first row whose
// pattern matches gives the port. A framework that reads PORT (which the box sets to
// the port) needs no args.
var boxAppFrameworks = []boxAppFramework{
	{"next", regexp.MustCompile(`(^|\s|/)next\s+(dev|start)\b`), 3000, "", false},
	{"nuxt", regexp.MustCompile(`(^|\s|/)(nuxt|nuxi)\s+(dev|preview)\b`), 3000, boxHostPort, false},
	{"remix", regexp.MustCompile(`(^|\s|/)remix(-serve)?\s`), 3000, "", false},
	{"react-scripts", regexp.MustCompile(`(^|\s|/)react-scripts\s+start\b`), 3000, "", false},
	{"astro", regexp.MustCompile(`(^|\s|/)astro\s+(dev|preview)\b`), 4321, boxHostPort, false},
	{"angular", regexp.MustCompile(`(^|\s|/)ng\s+serve\b`), 4200, boxHostPort, false},
	{"vite preview", regexp.MustCompile(`(^|\s|/)vite\s+preview\b`), 4173, boxHostPort, false},
	{"vite", regexp.MustCompile(`(^|\s|/)vite(\s+(dev|serve))?(\s|$)`), 5173, boxHostPort, false},
	{"gatsby", regexp.MustCompile(`(^|\s|/)gatsby\s+develop\b`), 8000, boxHostPort, false},
	{"vue-cli", regexp.MustCompile(`(^|\s|/)vue-cli-service\s+serve\b`), 8080, boxHostPort, false},
	{"webpack", regexp.MustCompile(`(^|\s|/)(webpack\s+serve|webpack-dev-server)\b`), 8080, boxHostPort, false},
	{"storybook", regexp.MustCompile(`(^|\s|/)storybook\s+dev\b`), 6006, boxHostPort, false},
	{"django", regexp.MustCompile(`manage\.py\s+runserver\b`), 8000, "", false},
	{"flask", regexp.MustCompile(`(^|\s|/)flask\s+run\b`), 5000, "", false},
	{"uvicorn", regexp.MustCompile(`(^|\s|/)uvicorn\s`), 8000, "", false},
	{"gunicorn", regexp.MustCompile(`(^|\s|/)gunicorn\s`), 8000, "", false},
	{"rails", regexp.MustCompile(`(^|\s|/)rails\s+(s|server)\b`), 3000, "", false},
	{"node", regexp.MustCompile(`(^|\s|/)(nodemon|node|tsx|ts-node)\s+\S*(server|app|index|main)\.(c|m)?[jt]s\b`), 3000, "", true},
}

// boxExplicitPorts are the forms a command names its own port with, walked top-down.
var boxExplicitPorts = []*regexp.Regexp{
	regexp.MustCompile(`--port[=\s]+(\d{2,5})\b`),
	regexp.MustCompile(`(?:^|\s)-p[=\s]*(\d{2,5})\b`),
	regexp.MustCompile(`\bPORT=(\d{2,5})\b`),
	regexp.MustCompile(`--bind[=\s]+\S*:(\d{2,5})\b`),
	regexp.MustCompile(`(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::\]|\[::1\]):(\d{2,5})\b`),
}

// boxAppPort says whether p is a port the app scan accepts (rule B13: 1024 to 65535).
func boxAppPort(p int) bool { return p >= 1024 && p <= 65535 }

// boxExplicitPort is the port a command names itself (0: none).
func boxExplicitPort(cmd string) int {
	for _, re := range boxExplicitPorts {
		if m := re.FindStringSubmatch(cmd); m != nil {
			if p, err := strconv.Atoi(m[1]); err == nil && boxAppPort(p) {
				return p
			}
		}
	}
	return 0
}

// boxFrameworkOf is the framework row a command matches (false: none).
func boxFrameworkOf(cmd string) (boxAppFramework, bool) {
	for _, f := range boxAppFrameworks {
		if f.re.MatchString(cmd) {
			return f, true
		}
	}
	return boxAppFramework{}, false
}

// boxAppSource is one row of the start-command table: it returns a guess, or false.
type boxAppSource struct {
	name  string
	guess func(in BoxAppInput) (BoxAppGuess, bool)
}

// boxAppSources is THE start-command table, walked top-down: a Procfile's web line is
// the project's own word, then a package script, then a Python framework, then a Go
// main package.
var boxAppSources = []boxAppSource{
	{"procfile", boxGuessProcfile},
	{"package.json", boxGuessPackage},
	{"python", boxGuessPython},
	{"go", boxGuessGo},
}

// boxPortSources are where a port alone may come from when the start command named
// none, walked top-down.
var boxPortSources = []struct {
	from string
	file []string
	re   *regexp.Regexp
}{
	{"vite.config", []string{"vite.config.ts", "vite.config.js", "vite.config.mjs", "vite.config.mts"}, regexp.MustCompile(`\bport\s*:\s*(\d{2,5})\b`)},
	{"Dockerfile EXPOSE", []string{"Dockerfile"}, regexp.MustCompile(`(?im)^\s*EXPOSE\s+(\d{2,5})\b`)},
	{"the compose file's ports", []string{"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}, regexp.MustCompile(`(?m)^\s*-\s*["']?(?:[\d.]+:)?(?:\d{2,5}:)?(\d{2,5})(?:/tcp)?["']?\s*$`)},
}

// BoxGuessApp guesses the app's start command and port from the project's files.
func BoxGuessApp(in BoxAppInput) BoxAppGuess {
	var g BoxAppGuess
	for _, s := range boxAppSources {
		if got, ok := s.guess(in); ok {
			g = got
			break
		}
	}
	if g.Port == 0 {
		for _, ps := range boxPortSources {
			if p := boxPortFrom(in, ps.file, ps.re); p != 0 {
				g.Port = p
				if g.From == "" {
					g.From = ps.from
				} else {
					g.From += ", the port from " + ps.from
				}
				break
			}
		}
	}
	if g.Port == 0 {
		g.Port = g.soft
	}
	g.soft = 0
	g.Start = CleanText(g.Start, 400)
	return g
}

// boxPortFrom is the first accepted port a pattern finds in the named files.
func boxPortFrom(in BoxAppInput, files []string, re *regexp.Regexp) int {
	for _, name := range files {
		for _, m := range re.FindAllStringSubmatch(in.Files[name], 8) {
			if p, err := strconv.Atoi(m[1]); err == nil && boxAppPort(p) {
				return p
			}
		}
	}
	return 0
}

// boxGuessProcfile reads a Procfile's web line. A command that reads $PORT listens on
// whatever port the box sets.
func boxGuessProcfile(in BoxAppInput) (BoxAppGuess, bool) {
	for _, line := range strings.Split(in.Files["Procfile"], "\n") {
		name, cmd, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || strings.TrimSpace(name) != "web" || strings.TrimSpace(cmd) == "" {
			continue
		}
		cmd = strings.TrimSpace(cmd)
		g := BoxAppGuess{Start: cmd, From: "the Procfile's web line", Port: boxExplicitPort(cmd)}
		if g.Port == 0 {
			if f, ok := boxFrameworkOf(cmd); ok && !f.soft {
				g.Port = f.port
			} else if ok {
				g.soft = f.port
			} else if strings.Contains(cmd, "$PORT") || strings.Contains(cmd, "${PORT") {
				// The box sets PORT to the port the person picks; any will do.
				g.soft = 8000
			}
		}
		return g, true
	}
	return BoxAppGuess{}, false
}

// boxPackageScripts are the package scripts that start an app, in the order they are
// preferred: a development server needs no build first.
var boxPackageScripts = []string{"dev", "start", "serve", "preview"}

// boxNodeRunner is how the box installs the packages and runs a script, by the lock
// file the project has (walked top-down; the last row is npm without a lock file).
var boxNodeRunner = []struct {
	marker  string
	install string
	run     string
	dashes  bool
}{
	{"pnpm-lock.yaml", "npx --yes pnpm install --frozen-lockfile", "npx --yes pnpm run", false},
	{"yarn.lock", "npx --yes yarn install --frozen-lockfile", "npx --yes yarn run", false},
	{"package-lock.json", "npm ci", "npm run", true},
	{"npm-shrinkwrap.json", "npm ci", "npm run", true},
	{"", "npm install", "npm run", true},
}

// boxGuessPackage reads package.json's scripts.
func boxGuessPackage(in BoxAppInput) (BoxAppGuess, bool) {
	raw := in.Files["package.json"]
	if raw == "" {
		return BoxAppGuess{}, false
	}
	var pkg struct {
		Scripts map[string]string `json:"scripts"`
	}
	if json.Unmarshal([]byte(raw), &pkg) != nil {
		return BoxAppGuess{}, false
	}
	for _, name := range boxPackageScripts {
		cmd := strings.TrimSpace(pkg.Scripts[name])
		if cmd == "" {
			continue
		}
		runner := boxNodeRunner[len(boxNodeRunner)-1]
		for _, r := range boxNodeRunner {
			if r.marker == "" || in.Present[r.marker] {
				runner = r
				break
			}
		}
		start := runner.install + " && " + runner.run + " " + name
		g := BoxAppGuess{From: "package.json's " + strconv.Quote(name) + " script", Port: boxExplicitPort(cmd)}
		if f, ok := boxFrameworkOf(cmd); ok {
			g.From += " (" + f.name + ")"
			args := ""
			switch {
			case g.Port == 0 && f.soft:
				g.soft = f.port
			case g.Port == 0:
				g.Port = f.port
				args = strings.ReplaceAll(f.args, "{port}", strconv.Itoa(f.port))
			case f.args != "" && !strings.Contains(cmd, "--host"):
				// The script names its port; it still has to listen where the scan looks.
				args = "--host 127.0.0.1"
			}
			if args != "" {
				if runner.dashes {
					args = "-- " + args
				}
				start += " " + args
			}
		}
		g.Start = start
		return g, true
	}
	return BoxAppGuess{}, false
}

// boxPyDeps finds the Python web frameworks a project depends on.
var boxPyDeps = regexp.MustCompile(`(?im)(?:^|["'\s,\[])(django|fastapi|flask|uvicorn)\s*(?:[=<>~!;\[,"'\s]|$)`)

// boxPythonApps is the Python table, walked top-down: the first framework the project
// depends on (and whose entry file exists, where it needs one) gives the command.
var boxPythonApps = []struct {
	dep, needs, from string
	start            func(in BoxAppInput) string
	port             int
}{
	{"django", "manage.py", "manage.py (Django)", func(BoxAppInput) string { return "python3 manage.py runserver 127.0.0.1:8000" }, 8000},
	{"fastapi", "", "the FastAPI dependency", boxUvicornStart, 8000},
	{"uvicorn", "", "the uvicorn dependency", boxUvicornStart, 8000},
	{"flask", "", "the Flask dependency", func(BoxAppInput) string { return "python3 -m flask run --host 127.0.0.1 --port 5000" }, 5000},
}

// boxUvicornStart starts an ASGI app from main.py or app.py ("" when neither exists).
func boxUvicornStart(in BoxAppInput) string {
	for _, m := range []string{"main", "app"} {
		if in.Present[m+".py"] {
			return "python3 -m uvicorn " + m + ":app --host 127.0.0.1 --port 8000"
		}
	}
	return ""
}

// boxGuessPython reads requirements.txt and pyproject.toml for a web framework.
func boxGuessPython(in BoxAppInput) (BoxAppGuess, bool) {
	deps := map[string]bool{}
	for _, name := range []string{"requirements.txt", "pyproject.toml"} {
		for _, m := range boxPyDeps.FindAllStringSubmatch(in.Files[name], -1) {
			deps[strings.ToLower(m[1])] = true
		}
	}
	if in.Present["manage.py"] {
		deps["django"] = true
	}
	install := ""
	switch {
	case in.Files["requirements.txt"] != "":
		install = "python3 -m pip install -r requirements.txt && "
	case in.Files["pyproject.toml"] != "":
		install = "python3 -m pip install . && "
	}
	for _, a := range boxPythonApps {
		if !deps[a.dep] || (a.needs != "" && !in.Present[a.needs]) {
			continue
		}
		start := a.start(in)
		if start == "" {
			continue
		}
		return BoxAppGuess{Start: install + start, Port: a.port, From: a.from}, true
	}
	return BoxAppGuess{}, false
}

// boxGoListen finds a listen address literal in a Go main file.
var boxGoListen = regexp.MustCompile(`(?:ListenAndServe(?:TLS)?|Listen|\.Run|Addr\s*:)\s*\(?\s*(?:"tcp"\s*,\s*)?"[^"\s]*:(\d{2,5})"`)

// boxGuessGo reads a root main.go for the address it listens on.
func boxGuessGo(in BoxAppInput) (BoxAppGuess, bool) {
	src := in.Files["main.go"]
	if !strings.Contains(src, "package main") {
		return BoxAppGuess{}, false
	}
	for _, m := range boxGoListen.FindAllStringSubmatch(src, 8) {
		if p, err := strconv.Atoi(m[1]); err == nil && boxAppPort(p) {
			return BoxAppGuess{Start: "go run .", Port: p, From: "main.go's listen address"}, true
		}
	}
	return BoxAppGuess{}, false
}
