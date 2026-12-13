package main

import (
	"fmt"
	"io"
	"runtime"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/policy"
)

// runPrefixEnv applies argv's leading assignment words to environ the way a
// shell applies the words before a command, and returns the child's
// environment and the command to run (v1.49.2 lane GUARD, NODE-F12
// follow-up 5: `observer run -- X+=1 cmd` ran a binary named `X+=1` and
// exited 127). The guard reads the same words as the command's environment
// (policy.PrefixAssignment, its own reader), so what it judges is what
// runs:
//
//   - NAME=value sets NAME for the command;
//   - NAME+=value appends value to NAME's current value;
//   - NAME[sub]=value is refused the way bash refuses it ("not a valid
//     identifier", on stderr) and the command after it still runs.
//
// rest is empty when argv is only assignments: like a shell, there is then
// nothing to run.
func runPrefixEnv(environ, argv []string, stderr io.Writer) (env, rest []string) {
	env = environ
	copied := false
	i := 0
	for ; i < len(argv); i++ {
		w := argv[i]
		name, value, appends, subscripted, ok := policy.PrefixAssignment(w)
		if !ok {
			break
		}
		if subscripted {
			ident := len(w) - len(value) - 1 // NAME[sub], without `=value`
			if appends {
				ident-- // and without the `+` of `+=`
			}
			fmt.Fprintf(stderr, "observer run: `%s': not a valid identifier\n", w[:ident])
			continue
		}
		if !copied {
			env, copied = append([]string(nil), environ...), true // never write the caller's slice
		}
		if appends {
			value = runEnvValue(env, name) + value
		}
		env = append(env, name+"="+value) // the last value of a name is the one used
	}
	return env, argv[i:]
}

// runEnvValue returns NAME's last value in env ("" when unset); names compare
// without case on Windows, as its environment does.
func runEnvValue(env []string, name string) string {
	for j := len(env) - 1; j >= 0; j-- {
		k, v, ok := strings.Cut(env[j], "=")
		if !ok {
			continue
		}
		if k == name || (runtime.GOOS == "windows" && strings.EqualFold(k, name)) {
			return v
		}
	}
	return ""
}
