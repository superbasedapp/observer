package policy

import "testing"

// TestPowerShellFlowAndHashFormsRunTheirCommand pins review R6-M2 (v1.49.2
// lane GUARD round 7): `throw` and `exit` run the pipeline after them, as
// `return` does; a hash literal entry is `key = <statement>`, so its value
// runs, in a bare, typed, assigned or argument literal, glued or spaced,
// after a `;` and nested; a foreach collection is a pipeline. Messages,
// exit codes, literal values and ordinary loops still pass.
func TestPowerShellFlowAndHashFormsRunTheirCommand(t *testing.T) {
	t.Parallel()
	const approve = "observer guard approve x"
	ps := func(name, line, rule string, d Decision) stmtCase {
		return stmtCase{name, DialectPowerShell, line, rule, d}
	}
	deny, allow := DecisionDeny, DecisionAllow
	runStmtCases(t, []stmtCase{
		// throw and exit.
		ps("throw", `throw `+approve, "R-165", deny),
		ps("exit", `exit `+approve, "R-165", deny),
		ps("throw in a block", `if ($true) { throw `+approve+` }`, "R-165", deny),
		ps("throw a settings write", `throw Set-Content "$HOME\.claude\settings.json" '{}'`, "R-160", deny),
		ps("exit a home removal", `exit Remove-Item -Recurse -Force ~`, "R-101", deny),
		ps("bare throw", `throw`, "", allow),
		ps("bare exit", `exit`, "", allow),
		ps("exit code", `exit 1`, "", allow),
		ps("throw a message", `throw "failed"`, "", allow),
		ps("throw a variable", `throw $err`, "", allow),
		// Hash entries.
		ps("hash entry", `@{ a = `+approve+` }`, "R-165", deny),
		ps("quoted key", `@{ 'a' = `+approve+` }`, "R-165", deny),
		ps("ordered hash", `[ordered]@{ a = `+approve+` }`, "R-165", deny),
		ps("custom object", `[pscustomobject]@{ a = `+approve+` }`, "R-165", deny),
		ps("hash as an argument", `Write-Output @{ a = `+approve+` }`, "R-165", deny),
		ps("assigned hash", `$h = @{ a = `+approve+` }`, "R-165", deny),
		ps("hash entry writing settings", `@{ a = Set-Content "$HOME\.claude\settings.json" '{}' }`, "R-160", deny),
		ps("assigned hash removing home", `$r = @{ a = Remove-Item -Recurse -Force ~ }`, "R-101", deny),
		ps("glued entry", `@{a=`+approve+`}`, "R-165", deny),
		ps("glued second entry", `@{a=1;b=`+approve+`}`, "R-165", deny),
		ps("second entry", `@{ a = 1; b = `+approve+` }`, "R-165", deny),
		ps("second hash after a string value", `Write-Output @{a = 'x'} @{b = `+approve+`}`, "R-165", deny),
		ps("nested hash", `@{ a = @{ b = `+approve+` } }`, "R-165", deny),
		ps("entry assigning", `@{ a = $x = `+approve+` }`, "R-165", deny),
		ps("literal values", `@{ a = 1; b = 2 }`, "", allow),
		ps("benign command value", `@{ a = Get-Date }`, "", allow),
		ps("splatted request", `$p = @{Uri = "https://example.com/x"; Method = 'Post'}; Invoke-RestMethod @p`, "", allow),
		ps("header hash", `$h = @{Authorization = "Bearer $env:TOKEN"}; irm -Method Post -Headers $h https://example.com/x`, "", allow),
		ps("path value is a string", `@{ Path = "$HOME\.claude\settings.json" }`, "", allow),
		ps("unclosed literal", `@{ a = 'x'`, "", allow),
		// foreach collections.
		ps("foreach collection", `foreach ($i in `+approve+`) {}`, "R-165", deny),
		ps("foreach glued", `foreach($i in `+approve+`) {}`, "R-165", deny),
		ps("foreach removal", `foreach ($i in Remove-Item -Recurse -Force ~) {}`, "R-101", deny),
		ps("foreach over files", `foreach ($i in Get-ChildItem) { Write-Output $i }`, "", allow),
		ps("foreach over a range", `foreach ($i in 1..10) { $i }`, "", allow),
		ps("foreach over a variable", `foreach ($f in $files) { Remove-Item $f }`, "", allow),
		ps("-in operator", `$x -in @(1,2)`, "", allow),
		// A value the line assigns, in an operand or a command string
		// (V1492-GUARD-55).
		{"assigned operand removed", DialectPosix, `P=/home/u/.claude/settings.json; rm "$P"`, "R-160", deny},
		{"assigned redirect target", DialectPosix, `P=/home/u/.claude/settings.json; echo x > "$P"`, "R-160", deny},
		{"assigned trap string", DialectPosix, `T='` + approve + `'; trap "$T" EXIT`, "R-165", deny},
		{"assigned mise -c string", DialectPosix, `CMD='` + approve + `'; mise exec -c "$CMD"`, "R-165", deny},
		{"assigned in a branch", DialectPosix, `P=/tmp/x; if true; then P=/home/u/.claude/settings.json; fi; rm "$P"`, "R-160", deny},
		ps("assigned operand removed", `$p = 'C:\Users\u\.claude\settings.json'; Remove-Item $p`, "R-160", deny),
		{"assigned harmless operand", DialectPosix, `P=/tmp/a.txt; rm "$P"`, "", allow},
		{"assigned harmless string", DialectPosix, `T='ls -la'; eval "$T"`, "", allow},
	})
}
