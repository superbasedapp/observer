package policy

import "testing"

// TestCmdQuotedIfAndForCommandsRun pins review R6-M3 (v1.49.2 lane GUARD
// round 7). (a) cmd's `if "A"==""` is one condition word whose empty right
// operand the lexer drops, so the command after it is the command the
// condition guards, not the operand; (b) `for /f` runs its command through
// cmd /c, which drops the quote the command starts with and the last one,
// in a `('...')` set and in the backquoted set of usebackq. Echoes, string
// sets and benign commands still pass.
func TestCmdQuotedIfAndForCommandsRun(t *testing.T) {
	t.Parallel()
	const approve = "observer guard approve x"
	cmd := func(name, line, rule string, d Decision) stmtCase {
		return stmtCase{name, DialectCmd, line, rule, d}
	}
	deny, allow := DecisionDeny, DecisionAllow
	runStmtCases(t, []stmtCase{
		// (a) The empty quoted right operand.
		cmd("empty operand", `if "%a%"=="" `+approve, "R-165", deny),
		cmd("argument operand", `if "%1"=="" `+approve, "R-165", deny),
		cmd("tilde argument", `if "%~1"=="" `+approve, "R-165", deny),
		cmd("not", `if not "%a%"=="" `+approve, "R-165", deny),
		cmd("case-insensitive", `if /i "%a%"=="" `+approve, "R-165", deny),
		cmd("both empty", `if ""=="" `+approve, "R-165", deny),
		cmd("echo off", `@if "%a%"=="" `+approve, "R-165", deny),
		cmd("nested if", `if "%a%"=="" if "%b%"=="" `+approve, "R-165", deny),
		cmd("home removal", `if "%a%"=="" rd /s /q %USERPROFILE%\.claude`, "R-101", deny),
		cmd("operand with value", `if "%a%"=="b" `+approve, "R-165", deny),
		cmd("spaced operator", `if "%a%" == "" `+approve, "R-165", deny),
		cmd("unquoted", `if %a%==b `+approve, "R-165", deny),
		cmd("guarded echo", `if "%a%"=="" echo hi`, "", allow),
		cmd("guarded blocks", `if "%a%"=="" (echo hi) else (echo no)`, "", allow),
		cmd("echo of a comparison", `echo "a"==""`, "", allow),
		// (b) The cmd /c quote rule.
		cmd("quoted for /f command", `for /f "delims=" %i in ('"`+approve+`"') do @echo %i`, "R-165", deny),
		cmd("usebackq quoted command", "for /f \"usebackq delims=\" %i in (`\""+approve+"\"`) do @echo %i", "R-165", deny),
		cmd("quoted program path", `for /f "tokens=*" %i in ('"C:\Program Files\superbased\observer.exe" guard approve x') do @echo %i`, "R-165", deny),
		cmd("usebackq program path", "for /f \"usebackq tokens=*\" %i in (`\"C:\\Program Files\\x\\observer.exe\" guard approve x`) do @echo %i", "R-165", deny),
		cmd("quoted home removal", `for /f "delims=" %i in ('"rd /s /q %USERPROFILE%\.claude"') do @echo %i`, "R-101", deny),
		cmd("unquoted for /f command", `for /f "delims=" %i in ('`+approve+`') do @echo %i`, "R-165", deny),
		// Review R7-M3 (follow-up): cmd /c skips the blanks before the
		// quote, so a space inside the set's quote changes nothing.
		cmd("blank before the quoted command", `for /f %i in (' "`+approve+`"') do echo %i`, "R-165", deny),
		cmd("two blanks before the quoted command", `for /f %i in ('  "`+approve+`"') do echo %i`, "R-165", deny),
		cmd("tab before the quoted command", "for /f %i in ('\t\""+approve+"\"') do echo %i", "R-165", deny),
		cmd("blank before a quoted home removal", `for /f %i in (' "rd /s /q %USERPROFILE%\.claude"') do echo %i`, "R-101", deny),
		cmd("blank before an unquoted command", `for /f %i in (' `+approve+`') do echo %i`, "R-165", deny),
		cmd("blank before a quoted dir", `for /f %i in (' "dir /b"') do echo %i`, "", allow),
		cmd("blank before an unquoted dir", `for /f %i in (' dir /b') do echo %i`, "", allow),
		cmd("quoted git status", `for /f "delims=" %i in ('"git status"') do @echo %i`, "", allow),
		cmd("quoted echo", `for /f "delims=" %i in ('"echo hi"') do @echo %i`, "", allow),
		cmd("usebackq quoted dir", "for /f \"usebackq\" %i in (`\"dir /b\"`) do @echo %i", "", allow),
		cmd("string set", `for /f "delims=" %i in ("`+approve+`") do @echo %i`, "", allow),
		cmd("usebackq file set", `for /f "usebackq delims=" %i in ("file.txt") do @echo %i`, "", allow),
		// V1492-GUARD-56 (lane-3): POSIX wrappers on a Windows PATH, and a
		// wrapper's or runner's line, in the cmd dialect.
		cmd("nice", `nice rm -rf ~`, "R-101", deny),
		cmd("flock line", `flock /tmp/l -c "`+approve+`"`, "R-165", deny),
		cmd("mise line", `mise x -c "`+approve+`"`, "R-165", deny),
		cmd("cmd's timeout is a sleep", `timeout /t 5 /nobreak`, "", allow),
	})
}
