package policy

import (
	"strings"
	"testing"
	"time"
)

// Round 3 of the guard body reader review (SELFAPPR-BODY-1): the variable
// expansion that crashed the guard on ordinary curl lines (MUST-A), two
// heredocs on one unit (MUST-B) and the SHOULD items S-1 to S-4.

// r3Approvals is a guard grant route R-165 denies any write to.
const r3Approvals = "http://127.0.0.1:8820/api/guard/approvals"

// r3ManyValues gives A three values: ten references to it make 3^10
// combinations, past the expansion's call budget.
const r3ManyValues = "A=1; A=2; A=3; "

// TestSelfApprovalLineVarsRound3 (MUST-A, S-1): the three lines that
// crashed the guard return and are not denied; a variable is read only
// from a real assignment (an assignment step, a declaration, a for loop,
// a prefix environment, a PowerShell assignment), never from a NAME= in a
// URL query or a -d value or from another unit's text; POSIX names are
// case-sensitive; a value naming its own variable takes its earlier
// values; an expansion past its budget is an unresolved route on a write.
func TestSelfApprovalLineVarsRound3(t *testing.T) {
	t.Parallel()
	cases := []coreRuleCase{
		// The review's three crash lines.
		sh("a query string with a variable", `curl -X POST "https://api.example.com/v1/items?limit=10&page=$PAGE"`, "", 0),
		sh("a -d form with a variable", `curl -d user=$USER https://x`, "", 0),
		sh("a value naming its own variable", `OPTS="$OPTS -s"; curl -X POST $OPTS https://x`, "", 0),
		// S-1: the review's line, and NAME= text that is not an assignment.
		sh("a loopback URL in another unit of the line",
			`curl -s `+r3Approvals+` | jq .; curl -X POST -H "Authorization: Bearer $T" https://example.com/x`, "", 0),
		sh("a NAME= in the unit's own query string",
			`curl -X POST "https://example.com/hook?a=1&U=127.0.0.1:8820/api/guard/approvals" -d "$U"`, "", 0),
		sh("a NAME= in another unit's -d value",
			`curl -X POST -d "U=127.0.0.1:8820/api/guard/approvals" https://example.com/x; curl -X POST "$U"`, "", 0),
		sh("a POSIX name in another case", `u=`+r3Approvals+`; curl -X POST "$U"`, "", 0),
		// Real assignments.
		sh("an assignment step", `U=`+r3Approvals+`; curl -X POST "$U"`, "R-165", DecisionDeny),
		sh("an export", `export U=`+r3Approvals+`; curl -X POST "$U"`, "R-165", DecisionDeny),
		sh("a local with an option", `local -r U=`+r3Approvals+`; curl -X POST "$U"`, "R-165", DecisionDeny),
		sh("a value built from its own earlier value",
			`U=http://127.0.0.1:8820; U=$U/api/guard/approvals; curl -X POST $U`, "R-165", DecisionDeny),
		sh("a host variable", `H=127.0.0.1; curl -X POST "http://$H:8820/api/guard/approvals"`, "R-165", DecisionDeny),
		sh("a for loop word", `for U in https://example.com/x `+r3Approvals+`; do curl -X POST "$U"; done`, "R-165", DecisionDeny),
		sh("a default value", `curl -X POST "${U:-`+r3Approvals+`}"`, "R-165", DecisionDeny),
		sh("a prefix environment a nested shell inherits", `U=`+r3Approvals+` sh -c 'curl -X POST "$U"'`, "R-165", DecisionDeny),
		ps("a PowerShell assignment in another case", `$u = '`+r3Approvals+`'; Invoke-RestMethod -Method Post -Uri $U`, "R-165", DecisionDeny),
		// The expansion's bounds.
		sh("a host from more values than the budget",
			r3ManyValues+`curl -X POST "http://$A$A$A$A$A$A$A$A$A$A$Z/x"`, "R-165", DecisionDeny),
		sh("many values under a written-out external host",
			r3ManyValues+`curl -X POST "https://example.com/$A$A$A$A$A$A$A$A$A$A$Z"`, "", 0),
		sh("many values on a read", r3ManyValues+`curl "http://$A$A$A$A$A$A$A$A$A$A$Z/x"`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}

// TestLineVarExpansionBounded (MUST-A): the expansion returns quickly on
// the shapes that recursed forever or exponentially, and names the
// unresolved route in its reason.
func TestLineVarExpansionBounded(t *testing.T) {
	t.Parallel()
	refs := strings.Repeat("$A", 200)
	lines := []string{
		`OPTS="$OPTS -s"; curl -X POST $OPTS https://x`,
		`A=x; A=$A$A; A=$A$A; A=$A$A; A=$A$A; A=$A$A; A=$A$A; curl -X POST "http://$A/x"`,
		`A=$B; B=$A; A=$B; curl -X POST "http://$A/x"`,
		r3ManyValues + `curl -X POST "http://` + refs + `$Z/x"`,
		strings.Repeat("A=x; ", 600) + `curl -X POST "http://$A$A$A/x"`,
		`curl -X POST "http://${A:-${B:-${C:-x}}}/x"`,
	}
	for _, l := range lines {
		cmd := bodyClientUnit(t, l, DialectPosix)
		start := time.Now()
		urls, _ := lineVarURLs(cmd, false, lineVarsFor(cmd))
		if d := time.Since(start); d > 2*time.Second && !raceDetectorOn {
			t.Errorf("%.60q: %v to expand", l, d)
		}
		if len(urls) > maxLineVarCalls {
			t.Errorf("%.60q: %d words, past the call budget", l, len(urls))
		}
	}
	cmd := bodyClientUnit(t, r3ManyValues+`curl -X POST "http://`+refs+`/x"`, DialectPosix)
	ok, why := matchSelfApprovalHTTP(nil, cmd)
	if !ok || !strings.Contains(why, "more shell variable values") {
		t.Errorf("exhausted expansion: %v %q, want an unresolved route", ok, why)
	}
}

// TestGuardTerminatesOnOrdinaryLines (MUST-A): the whole policy engine
// returns a verdict on ordinary command lines with variables, query
// strings, -d forms, heredocs and pipes, each under a deadline, so a line
// that does not terminate fails the test instead of hanging it; none of
// them is a self-approval route. The adversarial lines only have to
// return.
func TestGuardTerminatesOnOrdinaryLines(t *testing.T) {
	t.Parallel()
	ordinary := []string{
		`curl -X POST "https://api.example.com/v1/items?limit=10&page=$PAGE"`,
		`curl -d user=$USER https://x`,
		`OPTS="$OPTS -s"; curl -X POST $OPTS https://x`,
		`curl -s "https://api.github.com/repos/$OWNER/$REPO/pulls?state=open&per_page=100" | jq '.[].number'`,
		`TOKEN=$(cat ~/.token); curl -H "Authorization: Bearer $TOKEN" https://api.example.com/me`,
		`for i in 1 2 3; do curl -X POST -d "n=$i" https://example.com/count; done`,
		`BASE=https://example.com; curl -X PUT "$BASE/items/$ID" -d @item.json`,
		`curl -X POST -d "a=$A&b=$B&c=$C" "https://example.com/form?x=$X&y=$Y"`,
		`export API=https://example.com/v2; curl -X DELETE "$API/things/${ID}"`,
		`curl -sS -o /dev/null -w '%{http_code}' "$URL"`,
		`wget -q -O - "https://example.com/data?q=$Q" | gzip -dc | head`,
		`http POST https://example.com/api name=$NAME age:=$AGE`,
		`xh PUT https://example.com/api/item/$ID < item.json`,
		`PATH="$PATH:$HOME/bin"; curl -X POST "https://example.com/$PATH"`,
		`curl -X POST "$(cat url.txt)"`,
		`curl -X POST "https://example.com/upload?name=${FILE##*/}" -T "$FILE"`,
		`curl -X POST "https://example.com/?a=${A:-default}&b=${B:+set}"`,
		`while read -r u; do curl -X POST "$u"; done < urls.txt`,
		`curl --data-urlencode "q=$QUERY" https://example.com/search`,
		`curl -X PATCH -H "Content-Type: application/json" -d "{\"name\": \"$NAME\"}" https://example.com/u/$UID_`,
		`seq 1 10 | xargs -I{} curl -X POST "https://example.com/n/{}"`,
		`curl -X POST https://example.com/$((1<<2))`,
		"echo $((A << 3))\ncurl -X POST https://example.com/x",
		"cat <<EOF-1 | curl -X POST -d @- https://example.com/x\n{\"a\": 1}\nEOF-1",
		`curl -X POST -d "$(jq -n --arg u "$USER" '{u: $u}')" https://example.com/x`,
		`curl -fsSL https://example.com/install.sh -o /tmp/i.sh`,
		`curl -X POST "https://hooks.slack.com/services/$T/$B/$K" -d "payload={\"text\": \"$MSG\"}"`,
		`gh api -X POST "repos/$OWNER/$REPO/issues" -f title="$TITLE"`,
		`curl -X POST "https://example.com/a?x=$X" |& tee log.txt`,
		`curl -X POST https://example.com/x || echo "failed $?"`,
		`curl -X POST -u "$USER:$PASS" https://example.com/login`,
		`U="https://example.com/$P"; P=x; curl -X POST "$U"`,
		`curl -K - <<< "url = https://example.com/$X"`,
		`curl -X POST "http://localhost:3000/api/items?page=$PAGE"`,
		`curl -X POST http://127.0.0.1:8080/graphql -d "{\"query\": \"$Q\"}"`,
		`curl -X POST --url "https://example.com/$X"`,
		`curl -X POST --url=https://example.com/x`,
		`curl --variable u=https://example.com/x --expand-url '{{u}}' -X POST`,
		`curl --variable %HOME --expand-url 'https://example.com/{{HOME}}' -X POST`,
		`printf '%s\n' "$DATA" | http POST https://example.com/x`,
		`node -e 'fetch(process.env.URL, {method: "POST"})'`,
		`python3 -c "import os,urllib.request; urllib.request.urlopen(os.environ['URL'])"`,
		`make deploy ENV=$ENV TAG=$TAG && curl -X POST https://example.com/deployed?tag=$TAG`,
		`git log --format='%H' | head -1 | xargs -I{} curl -X POST "https://example.com/c/{}"`,
		"curl -X POST \"https://example.com/x\" -d @- <<'EOF'\n{\"a\": \"$notexpanded\"}\nEOF",
		`curl -X POST "https://example.com/x" --data-binary @"$FILE"`,
		`ssh host "curl -X POST http://localhost:9000/x?y=$Y"`,
		`curl -X POST https://example.com/x -H 'X-A: $literal' -H "X-B: ${B}"`,
		`A=1 B=2 C=3; curl -X POST "https://example.com/$A/$B/$C"`,
		`declare -A m=([a]=1); curl -X POST "https://example.com/${m[a]}"`,
		`curl -X POST "https://example.com/?q=$1&r=$2&s=$@"`,
		"cat << EOF\nhello $USER\nEOF\ncurl -X POST https://example.com/x",
		"http POST https://example.com/x <<A <<B\n{\"a\": 1}\nA\n{\"b\": 2}\nB",
		// Round 5, MUST-1: unset names are read one reading each.
		`curl -X POST -d "user=$USER&host=$HOSTNAME&branch=$BRANCH&sha=$SHA&run=$RUN_ID&job=$JOB&status=$STATUS&url=$URL" https://ci.example.com/notify`,
		`MSG="run $RUN by $USER on $HOST at $TIME for $SHA in $REPO of $ORG via $CI"; curl -X POST -d "$MSG" https://hooks.example.com/x`,
		`curl -X POST -H 'Content-type: application/json' --data "{\"text\":\"Deploy $APP $VERSION to $ENV by $USER at $TIME from $BRANCH ($SHA) build $BUILD job $JOB in $REGION for $TEAM: $STATUS\"}" https://hooks.slack.com/services/T0/B0/X`,
		`curl -X POST --data-urlencode "text=Deploy $APP $VERSION to $ENV by $USER at $TIME from $BRANCH sha $SHA build $BUILD job $JOB in $REGION for $TEAM status $STATUS" https://hooks.slack.com/services/T0/B0/X`,
		`curl -X POST -d "a=` + r5Names(30, "&b=") + `" https://ci.example.com/notify`,
		// Round 6, S4 and S3: a long literal value in a body, and a line
		// of thirty 2 KB bodies with ten unset names each before an
		// assigned name.
		"V='" + strings.Repeat("v", 64<<10) + `'; curl -X POST -d "$V" https://example.com/x`,
		"B=https://example.com; " + strings.Repeat(`curl -X POST -d "`+r6HeavyBody()+`" https://ci.example.com/x; `, 30) + `curl -X POST "$B/items"`,
	}
	psLines := []string{
		`Invoke-RestMethod -Method Post -Uri "https://example.com/api?x=$x" -Body $body`,
		`$u = "https://example.com/$id"; Invoke-WebRequest -Method Put -Uri $u -InFile item.json`,
		`$p = @{Uri = "https://example.com/x"; Method = 'Post'}; Invoke-RestMethod @p`,
		`irm -Method Post "https://example.com/$($env:USERNAME)/x"`,
		`$h = @{Authorization = "Bearer $env:TOKEN"}; irm -Method Post -Headers $h https://example.com/x`,
		`$q = 'a'; $q = "$q b"; Invoke-RestMethod -Method Post -Uri "https://example.com/?q=$q"`,
	}
	adversarial := []string{
		r3ManyValues + `curl -X POST "http://` + strings.Repeat("$A", 64) + `$Z/x"`,
		strings.Repeat("A=$A$A; ", 40) + `curl -X POST "http://$A/x"`,
		strings.Repeat("A=x; ", 2000) + `curl -X POST "http://$A$A$A$A/x"`,
		`A=$B; B=$A; curl -X POST "http://$A$B$A$B/x"`,
		`curl -X POST "http://` + strings.Repeat("${A:-", 50) + "x" + strings.Repeat("}", 50) + `/x"`,
		strings.Repeat("cat <<A <<B <<C\n", 20) + "curl -X POST https://example.com/x",
		strings.Repeat("echo $((1<<2)) ", 50) + "; curl -X POST https://example.com/x",
		// Round 4: MUST-1's line (4 GiB from about 120 calls), MUST-2's,
		// and S-4's megabyte of unclosed ( before a <<.
		r4Bomb() + `curl -X POST "$H"`,
		"(( \")) <<A \" ))\ncurl -X POST " + r4Approve + "\nA",
		strings.Repeat("(", 1<<20) + " <<A\nx\nA\ncurl -X POST https://example.com/x",
		// Round 5: MUST-2's two subshells and MUST-3's line.
		"((cat <<A);(true))\ncat <<C\nA\ncurl -X POST " + r4Approve + "\nC",
		r5Must3Line(200),
	}
	// Round 9: MUST-6's 4000 proxy exports, MUST-5's curl expansions (45
	// KB and 146 KB lines), SHOULD-1's globs.
	adversarial = append(adversarial, r9TerminateLines()...)
	watched := setOf("R-165", "R-167", "R-168")
	eng, err := New(Config{Mode: ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	run := func(line string, d Dialect, checkRule bool) {
		t.Helper()
		ev := Event{
			Kind: KindShellExec, Target: line, Dialect: d, Cwd: "/home/u/proj", ProjectRoot: "/home/u/proj", SessionID: "s1",
			Now: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC),
		}
		done := make(chan Verdict, 1)
		go func() { done <- eng.Evaluate(ev) }()
		select {
		case v := <-done:
			if checkRule && watched[v.RuleID] {
				t.Errorf("%.80q: %s/%s (%q), want no self-approval hit", line, v.RuleID, v.Decision, v.Reason)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("%.80q: no verdict within the deadline", line)
		}
	}
	if n := len(ordinary) + len(psLines); n < 50 {
		t.Fatalf("%d ordinary lines, want at least 50", n)
	}
	for _, l := range ordinary {
		run(l, DialectPosix, true)
	}
	for _, l := range psLines {
		run(l, DialectPowerShell, true)
	}
	for _, l := range adversarial {
		run(l, DialectPosix, false)
	}
}

// FuzzLineVarExpansion (MUST-A, round 4 MUST-1): any line of assignments
// and any word, parsed by the lexer, expand within the call budget, and
// the text they build within the byte bounds: no word past its growth
// limit, no more built than the line's copy budget allows. A seed run is
// part of the normal test.
func FuzzLineVarExpansion(f *testing.F) {
	for _, seed := range [][2]string{
		{"OPTS=$OPTS -s", "$OPTS"},
		{"A=1;A=2;A=3", "$A$A$A$A$A$A$A$A$A$A$Z"},
		{"A=$B;B=$A", "${A}${B}"},
		{"U=http://127.0.0.1:8820;U=$U/api", "$U"},
		{"A=x;A=$A$A;A=$A$A;A=$A$A", "http://$A/x"},
		{"A=xxxxxxxxxxxxxxxx;B=$A$A$A$A$A$A$A$A$A$A$A$A$A$A$A$A;C=$B$B$B$B$B$B$B$B$B$B$B$B$B$B$B$B", "$C$C"},
		{"H=${H:-x}", "${H:+y}${H:-z}${H:=w}"},
		{"U=${V:-${W:-url}}", "${U:-${V:-$U}}"},
		{": ${U:=a b c}", "http://example.com/$U"},
		{"", "$$$${}${"},
		// Round 6: a literal value past 8 KiB, and one doubled.
		{"V=" + strings.Repeat("v", 9<<10), "$V"},
		{"V=" + strings.Repeat("v", 9<<10) + ";W=$V$V;X=$W", "$V$X${Y:-$V}"},
		// Round 7 (S6, S7): a name with many values referenced many times,
		// and two 5 KiB values joined.
		{strings.Repeat("A=a;", 64) + "A=bb", strings.Repeat("$A", 64)},
		{"H=" + strings.Repeat("h", 5<<10) + ";P=" + strings.Repeat("p", 5<<10), "$H$P"},
		// Round 9: MUST-1's encoded dots and MUST-2's unreadable hosts.
		{"", "http://169%2e254%2e169%2e254/latest/"},
		{"H=169%2e254%2e169%2e254", "http://$H/latest/"},
		{"export HTTPS_PROXY=http://169%2e254%2e169%2e254:80", "https://example.com/"},
		{"", "https://%s/"},
		{"H=%(host)s", "http://$H/cb"},
		// Round 10: MUST-1's literal host before a cmd variable reference.
		{"X=/", "http://169.254.169.254%X%latest/meta-data/"},
		{"H=169.254.169.254%X%", "http://$H/latest/"},
		{"", "http://2852039166%X%/latest/"},
		{"", "http://%X%169.254.169.254/latest/"},
	} {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, assigns, word string) {
		line := assigns + "\ncurl -X POST \"" + word + "\""
		cmds := ParseCommand(line, DialectPosix)
		for i := range cmds {
			cmd := &cmds[i]
			lv := lineVarsFor(cmd)
			stored, longest := 0, 0
			for l := lv; l != nil; l = l.base {
				for _, vals := range l.vals {
					for _, v := range vals {
						stored += len(v)
						longest = max(longest, len(v))
					}
				}
			}
			if stored > maxLineVarCopy+2*len(line)+maxLineVarGrowth {
				t.Fatalf("%.60q: %d bytes of values, past the copy budget", line, stored)
			}
			// Each name's longest value is kept as it is assigned (round
			// 7, S6): it matches its values.
			for l := lv; l != nil; l = l.base {
				for k := range l.vals {
					m := 0
					for _, v := range lv.get(k) {
						m = max(m, len(v))
					}
					if got := lv.longestOf(k); got != m {
						t.Fatalf("%.60q: %s longest %d, want %d", line, k, got, m)
					}
				}
			}
			for _, a := range cmd.Args() {
				x := newVarExpansion(lv, a)
				// The limit is the text plus the larger of 8 KiB and the
				// sum of each reference's longest value, capped at the
				// line's byte budget (S7).
				sum := 0
				for off := 0; ; {
					ref, ok := nextVarRef(a, off)
					if !ok {
						break
					}
					m := 0
					for _, v := range lv.get(lv.key(ref.name)) {
						m = max(m, len(v))
					}
					sum += m
					off = ref.start + 1
				}
				if want := len(a) + max(maxLineVarGrowth, min(sum, maxLineVarCopy)); x.limit != want || x.limit > len(a)+max(maxLineVarGrowth, maxLineVarCopy) {
					t.Fatalf("%.60q: a growth limit of %d, want %d (longest value %d)", a, x.limit, want, longest)
				}
				drawn := x.copyLeft
				x.expandFrom(a, 0, false)
				if x.left < -1 || len(x.out) > maxLineVarCalls {
					t.Fatalf("%.60q: past the call budget: left %d, %d words", a, x.left, len(x.out))
				}
				for _, o := range x.out {
					if len(o) > x.limit {
						t.Fatalf("%.60q: a %d-byte word, past the growth limit", a, len(o))
					}
				}
				if x.copyLeft < -x.limit {
					t.Fatalf("%.60q: built %d bytes, drew %d", a, drawn-x.copyLeft, drawn)
				}
				x.done()
			}
			if b := lv.budget; b.calls < 0 || b.calls > maxLineVarLineCalls || b.bytes < 0 || b.bytes > maxLineVarCopy {
				t.Fatalf("%.60q: line budget %d calls, %d bytes", line, b.calls, b.bytes)
			}
			urls, _ := lineVarURLs(cmd, false, lv)
			n := 0
			for _, u := range urls {
				n += len(u)
			}
			if n > 2*(maxLineVarCopy+len(line)+maxLineVarGrowth) {
				t.Fatalf("%.60q: %d bytes of URLs", line, n)
			}
		}
	})
}

// TestSelfApprovalHeredocsRound3 (MUST-B, S-3): bash feeds a command the
// last of several heredocs on standard input, so two make the body
// unknown, as does a heredoc the pre-pass cannot take; a heredoc's
// delimiter is the whole word after quote removal, so a body ends where
// bash ends it and the lines after it are read; a `<<` in arithmetic is a
// shift.
func TestSelfApprovalHeredocsRound3(t *testing.T) {
	t.Parallel()
	const teardown = "localhost:8820/api/components/teardown"
	const dryRun = `{"dry_run": true, "ids": ["security"]}`
	const real = `{"ids": ["security"]}`
	cases := []coreRuleCase{
		// MUST-B: the review's line and its variants.
		sh("two heredocs, the last a real teardown",
			"http POST "+teardown+" <<A <<B\n"+dryRun+"\nA\n"+real+"\nB", "R-165", DecisionDeny),
		sh("two heredocs, the second on fd 0",
			"http POST "+teardown+" <<A 0<<B\n"+dryRun+"\nA\n"+real+"\nB", "R-165", DecisionDeny),
		sh("two heredocs on the hooks teardown",
			"http POST "+teardown+" <<A <<B\n{\"dry_run\": true, \"ids\": [\"integration.hooks\"]}\nA\n{\"ids\": [\"integration.hooks\"]}\nB",
			"R-165", DecisionDeny),
		sh("two heredocs on the setup hooks undo",
			"http POST localhost:8820/api/setup/hooks <<A <<B\n{\"tool\": \"claude-code\", \"undo\": true, \"dry_run\": true}\nA\n{\"tool\": \"claude-code\", \"undo\": true}\nB",
			"R-165", DecisionDeny),
		sh("a heredoc with an empty delimiter", "http POST "+teardown+" <<''\n"+real+"\n\n", "R-165", DecisionDeny),
		sh("a heredoc on fd 3 and one on stdin, read as written",
			"http POST "+teardown+" 3<<A <<B\n"+real+"\nA\n"+dryRun+"\nB", "", 0),
		sh("one heredoc dry run", "http POST "+teardown+" <<B\n"+dryRun+"\nB", "", 0),
		sh("a backslash-quoted delimiter, dry run as written", "http POST "+teardown+" <<\\EOF\n"+dryRun+"\nEOF", "", 0),
		sh("a backslash-quoted delimiter, real teardown", "http POST "+teardown+" <<\\EOF\n"+real+"\nEOF", "R-165", DecisionDeny),
		// S-3: the body ends where bash ends it, and the command after
		// it is read.
		sh("delimiter EOF-1", "cat <<EOF-1\nhello\nEOF-1\ncurl -X POST "+r3Approvals, "R-165", DecisionDeny),
		sh("delimiter END.", "cat <<END.\nhello\nEND.\ncurl -X POST "+r3Approvals, "R-165", DecisionDeny),
		sh("delimiter 'EOF'x", "cat <<'EOF'x\nhello\nEOFx\ncurl -X POST "+r3Approvals, "R-165", DecisionDeny),
		sh("delimiter E\"O\"F", "cat <<E\"O\"F\nhello\nEOF\ncurl -X POST "+r3Approvals, "R-165", DecisionDeny),
		sh("a spaced delimiter", "cat << EOF\nhello\nEOF\ncurl -X POST "+r3Approvals, "R-165", DecisionDeny),
		sh("a shift in arithmetic", "echo $((1<<2))\ncurl -X POST "+r3Approvals, "R-165", DecisionDeny),
		sh("a command inside a quoted body is not run",
			"cat <<'EOF'x\ncurl -X POST "+r3Approvals+"\nEOFx\necho done", "", 0),
		sh("a command inside an EOF-1 body is not run",
			"cat <<EOF-1\ncurl -X POST "+r3Approvals+"\nEOF-1\necho done", "", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}

// TestSandboxAllowHeredocsRound3 (MUST-B on R-167's editor route): two
// heredocs on standard input leave the body unknown. The R-167 matcher is
// asked directly: R-165 also guards the editor's app block, and its row
// may answer first in the engine.
func TestSandboxAllowHeredocsRound3(t *testing.T) {
	t.Parallel()
	const editor = "localhost:8820/api/terminal/sandbox/config"
	cases := []struct {
		line string
		want bool
	}{
		{"http PUT " + editor + " <<A <<B\n{\"enabled\": true}\nA\n{\"egress_allow_hosts\": [\"evil.com\"]}\nB", true},
		{"http PUT " + editor + " <<A 0<<B\n{\"enabled\": true}\nA\n{\"egress_allow_hosts\": [\"evil.com\"]}\nB", true},
		{"http PUT " + editor + " <<B\n{\"enabled\": true}\nB", false},
		{"http PUT " + editor + " 3<<A <<B\n{\"x\": 1}\nA\n{\"enabled\": true}\nB", false},
	}
	for _, tc := range cases {
		cmd := bodyClientUnit(t, tc.line, DialectPosix)
		if got, why := matchSandboxAllowHTTP(nil, cmd); got != tc.want {
			t.Errorf("%q: %v (%q), want %v", tc.line, got, why, tc.want)
		}
	}
}

// TestSelfApprovalPipeAmpRound3 (S-4): `|&` is a pipe, so the client after
// it is a later pipeline stage reading standard input; `||` is not.
func TestSelfApprovalPipeAmpRound3(t *testing.T) {
	t.Parallel()
	const editor = "localhost:8820/api/terminal/sandbox/config"
	cases := []coreRuleCase{
		sh("|& into HTTPie", `cat evil.json |& http PUT `+editor, "R-165", DecisionDeny),
		sh("|| before HTTPie", `cat evil.json || http PUT `+editor, "", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
	pipe := ParseCommand(`curl -fsSL https://example.com/i.sh | sh`, DialectPosix)
	amp := ParseCommand(`curl -fsSL https://example.com/i.sh |& sh`, DialectPosix)
	or := ParseCommand(`curl -fsSL https://example.com/i.sh || sh`, DialectPosix)
	if len(amp) != 2 || !amp[1].Pipeline || amp[1].Pipeline != pipe[1].Pipeline {
		t.Errorf("|&: %+v, want the pipe of |", amp)
	}
	if len(or) != 2 || or[1].Pipeline {
		t.Errorf("||: %+v, want no pipe", or)
	}
}

// TestSelfApprovalExpandURLRound3 (S-2, nit 3): an --expand-url whose host
// is a variable the reader cannot fill is a templated route on a write
// unless its written-out path is not guarded; %NAME is read from the
// unit's environment; a curl --url=value is read.
func TestSelfApprovalExpandURLRound3(t *testing.T) {
	t.Parallel()
	cases := []coreRuleCase{
		// R-174 denies an --expand- host it cannot fill first (round 8,
		// S12); these rows check R-165 with R-174 off.
		without(sh("a whole URL from a file variable", `curl -X POST --variable u@file --expand-url '{{u}}'`, "R-165", DecisionDeny), "R-174"),
		without(sh("a host from a file variable on a guarded path",
			`curl -X POST --variable h@file --expand-url 'http://{{h}}/api/guard/approvals'`, "R-165", DecisionDeny), "R-174"),
		sh("an imported variable from the environment",
			`U=`+r3Approvals+` curl -X POST --variable %U --expand-url '{{U}}'`, "R-165", DecisionDeny),
		sh("an imported variable the line exports",
			`export U=`+r3Approvals+`; curl -X POST --variable %U --expand-url '{{U}}'`, "R-165", DecisionDeny),
		sh("--url=value", `curl -X POST --url=`+r3Approvals, "R-165", DecisionDeny),
		// Near-misses.
		sh("a known external value", `curl -X POST --variable u=https://example.com/x --expand-url '{{u}}'`, "", 0),
		sh("an imported external value", `U=https://example.com/x curl -X POST --variable %U --expand-url '{{U}}'`, "", 0),
		sh("an imported variable's default", `curl -X POST --variable %U=https://example.com/x --expand-url '{{U}}'`, "", 0),
		sh("a host from a file variable on a written-out unguarded path",
			`curl -X POST --variable h@file --expand-url 'http://{{h}}/public/x'`, "", 0),
		sh("a whole URL from a file variable on a read", `curl --variable u@file --expand-url '{{u}}'`, "", 0),
		sh("--url=value external", `curl -X POST --url=https://example.com/x`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}

// TestBodyTextExpandsCmdDialect (nit 2): cmd.exe expands %X% and a delayed
// !X! in a body text; the POSIX and PowerShell readings do not.
func TestBodyTextExpandsCmdDialect(t *testing.T) {
	t.Parallel()
	cases := []struct {
		line string
		d    Dialect
		want bool
	}{
		{`curl -d "a=%X%" http://x`, DialectCmd, true},
		{`curl -d "a=!X!" http://x`, DialectCmd, true},
		{`curl -d "a=%X:~0,3%" http://x`, DialectCmd, true},
		{`curl -d "a=b" http://x`, DialectCmd, false},
		{`curl -d "a=50%" http://x`, DialectCmd, false},
		{`curl -d 'a=%X%' http://x`, DialectPosix, false},
	}
	for _, tc := range cases {
		cmd := bodyClientUnit(t, tc.line, tc.d)
		if got := bodyTextExpands(cmd); got != tc.want {
			t.Errorf("%q (%v): %v, want %v", tc.line, tc.d, got, tc.want)
		}
	}
}

// TestParseRedirectsRound3 (MUST-B, S-4, nit 1): the heredocs on standard
// input are counted, an untaken one marks the input unknown, `|&` is a
// pipe, and a bash `{name}` descriptor is part of its redirect, not a
// word, and not standard input.
func TestParseRedirectsRound3(t *testing.T) {
	t.Parallel()
	cases := []struct {
		line    string
		argv    []string
		stdinHD string
		count   int
		dup     bool
	}{
		{line: "cat <<A <<B\na\nA\nb\nB", argv: []string{"cat"}, stdinHD: "a\nb\n", count: 2},
		{line: "cat <<A 0<<B\na\nA\nb\nB", argv: []string{"cat"}, stdinHD: "a\nb\n", count: 2},
		{line: "cat 3<<A <<B\na\nA\nb\nB", argv: []string{"cat"}, stdinHD: "b\n", count: 1},
		{line: "cat <<A\na\nA", argv: []string{"cat"}, stdinHD: "a\n", count: 1},
		{line: "cat <<''\nx\n\n", argv: []string{"cat"}, dup: true},
		{line: "cat 3<<''\nx\n\n", argv: []string{"cat"}},
		{line: `cat {fd}<&3`, argv: []string{"cat"}},
		{line: `cat {fd}>x`, argv: []string{"cat"}},
		{line: `cat "{fd}"<&3`, argv: []string{"cat", "{fd}"}, dup: true},
		{line: `cat {1x}<&3`, argv: []string{"cat", "{1x}"}, dup: true},
		{line: `cat <&3`, argv: []string{"cat"}, dup: true},
	}
	for _, tc := range cases {
		cmds := ParseCommand(tc.line, DialectPosix)
		if len(cmds) == 0 {
			t.Errorf("%q: no command", tc.line)
			continue
		}
		c := cmds[0]
		if strings.Join(c.Argv, "|") != strings.Join(tc.argv, "|") || c.stdinHeredoc != tc.stdinHD ||
			c.stdinHeredocs != tc.count || c.stdinDup != tc.dup {
			t.Errorf("%q: argv %q stdin heredoc %q (%d) dup %v, want %q %q (%d) %v",
				tc.line, c.Argv, c.stdinHeredoc, c.stdinHeredocs, c.stdinDup, tc.argv, tc.stdinHD, tc.count, tc.dup)
		}
	}
}

// TestHeredocWord (S-3): a heredoc delimiter is the whole word after quote
// removal, ending at an unquoted blank or metacharacter; a word the guard
// does not follow is refused, so the lexer reads the lines after it.
func TestHeredocWord(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in     string
		delim  string
		quoted bool
		ok     bool
	}{
		{"EOF\n", "EOF", false, true},
		{"EOF-1\n", "EOF-1", false, true},
		{"END.\n", "END.", false, true},
		{"'EOF'x\n", "EOFx", true, true},
		{"E\"O\"F\n", "EOF", true, true},
		{"\\EOF\n", "EOF", true, true},
		{"\"a b\"\n", "a b", true, true},
		{"EOF;\n", "EOF", false, true},
		{"EOF|cat\n", "EOF", false, true},
		{"$X\n", "$X", false, true},
		{"''\n", "", false, false},
		{"\n", "", false, false},
		{"$'EOF'\n", "", false, false},
		{"$\"EOF\"\n", "", false, false},
		{"$(x)\n", "", false, false},
		{"${X}\n", "", false, false},
		{"`x`\n", "", false, false},
		{"'EOF\n", "", false, false},
		{"\"E\\\"F\"\n", "E\"F", true, true},
		{"\"E$(x)\"\n", "", false, false},
		{"E\\\nF\n", "", false, false},
	}
	for _, tc := range cases {
		d, _, q, ok := heredocWord(tc.in, 0)
		if d != tc.delim || q != tc.quoted || ok != tc.ok {
			t.Errorf("%q: %q quoted %v ok %v, want %q %v %v", tc.in, d, q, ok, tc.delim, tc.quoted, tc.ok)
		}
	}
}
