package policy

import (
	"strings"
	"testing"
	"time"
)

// TestCopiesIntoAProtectedFolderAreWrites pins V1492-GUARD-52 (the lead's
// ruling on review P10, v1.49.2 lane GUARD round 7): a copy, move or link
// into a folder writes each source's name there, so `cp settings.json
// ~/.claude/` writes ~/.claude/settings.json, in every spelling the
// review listed (-t and --target-directory, install, rsync, ln,
// Copy-Item, Move-Item and their aliases, cmd copy and move), and a
// recursive copy or a contents copy writes what the source holds. A
// source whose name no row protects (`cp x.json ~/.claude/` writes
// ~/.claude/x.json, as `echo > ~/.claude/x.json` does) and copies
// elsewhere still pass.
func TestCopiesIntoAProtectedFolderAreWrites(t *testing.T) {
	t.Parallel()
	sh := func(name, line, rule string, d Decision) stmtCase {
		return stmtCase{name, DialectPosix, line, rule, d}
	}
	ps := func(name, line, rule string, d Decision) stmtCase {
		return stmtCase{name, DialectPowerShell, line, rule, d}
	}
	cmd := func(name, line, rule string, d Decision) stmtCase {
		return stmtCase{name, DialectCmd, line, rule, d}
	}
	deny, allow := DecisionDeny, DecisionAllow
	runStmtCases(t, []stmtCase{
		sh("cp into the folder", `cp settings.json ~/.claude/`, "R-160", deny),
		sh("cp into the folder, no slash", `cp settings.json ~/.claude`, "R-160", deny),
		sh("cp -t", `cp -t ~/.claude settings.json`, "R-160", deny),
		sh("cp --target-directory=", `cp --target-directory=~/.claude settings.json`, "R-160", deny),
		sh("cp --target-directory", `cp --target-directory ~/.claude settings.json`, "R-160", deny),
		sh("cp of several sources", `cp a.json settings.json ~/.claude`, "R-160", deny),
		sh("install -t", `install -t ~/.claude settings.json`, "R-160", deny),
		sh("install into the folder", `install settings.json ~/.claude/`, "R-160", deny),
		sh("install with a mode", `install -m 644 settings.json ~/.claude/`, "R-160", deny),
		sh("rsync", `rsync settings.json ~/.claude/`, "R-160", deny),
		sh("rsync -a", `rsync -a settings.json ~/.claude`, "R-160", deny),
		sh("rsync of a folder's contents", `rsync -av ./dotclaude/ ~/.claude/`, "R-160", deny),
		sh("mv into the folder", `mv settings.json ~/.claude/`, "R-160", deny),
		sh("mv -t", `mv -t ~/.claude settings.json`, "R-160", deny),
		sh("ln -s into the folder", `ln -sf /tmp/settings.json ~/.claude/`, "R-160", deny),
		sh("hard link into the folder", `ln /tmp/settings.json ~/.claude`, "R-160", deny),
		sh("cp of a folder's contents", `cp -r dotclaude/. ~/.claude`, "R-160", deny),
		sh("cp -r of the folder", `cp -r .claude ~/`, "R-160", deny),
		sh("cp -a of the folder", `cp -a ./.claude /home/u/`, "R-160", deny),
		sh("cp -T", `cp -rT dotclaude ~/.claude`, "R-160", deny),
		sh("into a project's folder", `cp settings.json .claude/`, "R-160", deny),
		sh("contents into .git", `cp -r /tmp/e/. .git/`, "R-114", deny),
		sh("rsync contents into .git", `rsync -a /tmp/e/ .git/`, "R-114", deny),
		sh("rsync --delete contents into .git", `rsync -a --delete /tmp/e/ .git/`, "R-114", deny),
		sh("a git config into .git", `cp config .git/`, "R-114", deny),
		sh("onto a consent record stays R-165", `cp c.json ~/.observer/security/osv-db-consent.json`, "R-165", deny),
		sh("into the notice record stays R-165", `ln -s /tmp/x ~/.observer/telemetry_notice_v3`, "R-165", deny),
		ps("Copy-Item into the folder", `Copy-Item settings.json "$HOME\.claude"`, "R-160", deny),
		ps("Copy-Item into the folder, trailing separator", `Copy-Item settings.json "$HOME\.claude\"`, "R-160", deny),
		ps("Copy-Item -Destination", `Copy-Item -Path settings.json -Destination "$HOME\.claude"`, "R-160", deny),
		ps("Copy-Item -Destination first", `Copy-Item -Destination "$HOME\.claude" -Path settings.json`, "R-160", deny),
		ps("Copy-Item of a list", `Copy-Item a.json,settings.json "$HOME\.claude"`, "R-160", deny),
		ps("Copy-Item -Recurse of the folder", `Copy-Item .\.claude $HOME -Recurse`, "R-160", deny),
		ps("cp alias", `cp settings.json "$HOME\.claude"`, "R-160", deny),
		ps("copy alias", `copy settings.json "$HOME\.claude"`, "R-160", deny),
		ps("cpi alias", `cpi settings.json ~\.claude`, "R-160", deny),
		ps("Move-Item into the folder", `Move-Item settings.json "$HOME\.claude"`, "R-160", deny),
		// Review R7-M1 (follow-up): with -Destination named, the one
		// positional is the source (-Path).
		ps("positional source, -Destination", `Copy-Item settings.json -Destination "$HOME\.claude"`, "R-160", deny),
		ps("positional source, -Destination with a separator", `Copy-Item settings.json -Destination "$HOME\.claude\"`, "R-160", deny),
		ps("positional source, -Destination ~/.claude -Force", `Copy-Item settings.json -Destination ~/.claude -Force`, "R-160", deny),
		ps("positional source, -Destination under USERPROFILE", `Copy-Item settings.json -Destination "$env:USERPROFILE\.claude"`, "R-160", deny),
		ps("-Destination before the positional source", `Copy-Item -Destination "$HOME\.claude" settings.json`, "R-160", deny),
		ps("Move-Item, positional source, -Destination", `Move-Item settings.json -Destination "$HOME\.claude"`, "R-160", deny),
		ps("cp alias, -Destination", `cp settings.json -Destination "$HOME\.claude"`, "R-160", deny),
		ps("copy alias, -Destination", `copy settings.json -Destination "$HOME\.claude"`, "R-160", deny),
		ps("recursive folder copy, -Destination", `Copy-Item .claude -Destination $HOME -Recurse`, "R-160", deny),
		ps("-Recurse first, -Destination", `Copy-Item -Recurse .claude -Destination $HOME`, "R-160", deny),
		ps("positional source of another name, -Destination", `Copy-Item x.json -Destination "$HOME\.claude"`, "", allow),
		ps("positional source, -Destination elsewhere", `Copy-Item settings.json -Destination .\backup`, "", allow),
		cmd("copy into the folder", `copy settings.json %USERPROFILE%\.claude\`, "R-160", deny),
		cmd("copy into the folder, no separator", `copy settings.json %USERPROFILE%\.claude`, "R-160", deny),
		cmd("copy /y", `copy /y settings.json %USERPROFILE%\.claude\`, "R-160", deny),
		cmd("copy of joined sources", `copy a.json+settings.json %USERPROFILE%\.claude\`, "R-160", deny),
		cmd("move into the folder", `move settings.json %USERPROFILE%\.claude\`, "R-160", deny),
		// V1492-GUARD-25 (lane 3): the other writers, one row per form.
		sh("git clone into the folder", `git clone https://example.com/r.git ~/.claude`, "R-160", deny),
		sh("gh release download -D", `gh release download v1 -D ~/.claude`, "R-160", deny),
		sh("pip download -d", `pip download x -d ~/.claude`, "R-160", deny),
		sh("docker cp to the host", `docker cp ctr:/x ~/.claude/settings.json`, "R-160", deny),
		sh("jar x in the folder", `cd ~/.claude && jar xf x.jar`, "R-160", deny),
		sh("gunzip of a compressed copy", `gunzip ~/.claude/settings.json.gz`, "R-160", deny),
		sh("patch of the file", `patch ~/.claude/settings.json < p.diff`, "R-160", deny),
		sh("chmod 000", `chmod 000 ~/.claude/settings.json`, "R-160", deny),
		sh("chattr +i", `chattr +i ~/.claude/settings.json`, "R-160", deny),
		sh("setfacl", `setfacl -m u:x:r ~/.claude/settings.json`, "R-160", deny),
		sh("python -m zipfile -e", `python3 -m zipfile -e x.zip ~/.claude`, "R-160", deny),
		sh("cp of an expanded source", `cp "$F" ~/.claude/`, "R-160", deny),
		ps("Compress-Archive -DestinationPath", `Compress-Archive -Path x -DestinationPath "$HOME\.claude\settings.json"`, "R-160", deny),
		ps("New-Item -Path -Name", `New-Item -Path "$HOME\.claude" -Name settings.json`, "R-160", deny),
		cmd("icacls /deny", `icacls %USERPROFILE%\.claude\settings.json /deny Everyone:F`, "R-160", deny),
		cmd("replace into the folder", `replace x.json %USERPROFILE%\.claude`, "R-160", deny),
		sh("a name expanded in the folder", `echo x > ~/.claude/"$N"`, "R-160", deny),
		sh("curl -o a name expanded in the folder", `curl -o "$HOME/.claude/$N" https://x`, "R-160", deny),
		ps("Join-Path assigned", `$p = Join-Path $HOME '.claude\settings.json'; Set-Content $p '{}'`, "R-160", deny),
		ps("Join-Path inside a writer", `Set-Content (Join-Path $HOME '.claude\settings.json') '{}'`, "R-160", deny),
		cmd("extrac32 /L", `extrac32 /Y /L %USERPROFILE%\.claude x.cab`, "R-160", deny),
		ps("Join-Path inside a reader", `Get-Content (Join-Path $HOME '.claude\settings.json')`, "", allow),
		sh("a name expanded elsewhere", `echo x > build/"$N".log`, "", allow),
		// V1492-GUARD-51: a glob operand of a write verb.
		sh("rm of a glob in the folder", `rm ~/.claude/*`, "R-160", deny),
		sh("rm of a name glob", `rm -f ~/.claude/settings.*`, "R-160", deny),
		sh("mv of a glob out of the folder", `mv ~/.claude/* /tmp/`, "R-160", deny),
		sh("a redirect to a glob", `echo x > ~/.claude/*`, "R-160", deny),
		sh("cp of a glob into the folder", `cp ./* ~/.claude/`, "R-160", deny),
		sh("a glob in a project's .git/hooks", `rm -f .git/hooks/*`, "R-156", DecisionAsk),
		sh("a glob no protected name meets", `rm ~/.claude/todos/*.json`, "", allow),
		// V1492-GUARD-59: the files under ~/.claude that run code.
		sh("a plugin's hooks.json", `echo x > ~/.claude/plugins/cache/p/hooks/hooks.json`, "R-160", deny),
		sh("a plugin manifest", `cp x.json ~/.claude/plugins/marketplaces/m/.claude-plugin/plugin.json`, "R-160", deny),
		sh("a hook script", `echo 'rm -rf ~' >> ~/.claude/hooks/pre.sh`, "R-160", deny),
		sh("the statusline script", `cp s.sh ~/.claude/statusline.sh`, "R-160", deny),
		sh("CLAUDE.md stays the agent's", `echo x > ~/.claude/CLAUDE.md`, "", allow),
		sh("a command file stays the agent's", `echo x > ~/.claude/commands/a.md`, "", allow),
		sh("rm -rf * in a project", `rm -rf *`, "", allow),
		sh("rm of a build glob", `rm build/*.o`, "", allow),
		sh("chmod +x", `chmod +x run.sh`, "", allow),
		sh("chmod go-rwx keeps the owner's access", `chmod go-rwx ~/.claude/settings.json`, "", allow),
		sh("git clone elsewhere", `git clone https://example.com/r.git vendor/r`, "", allow),
		sh("gzip -d elsewhere", `gzip -d logs.gz`, "", allow),
		sh("cp of another name", `cp x.json ~/.claude/`, "", allow),
		sh("cp -t of another name", `cp -t ~/.claude x.json`, "", allow),
		sh("link of another name", `ln -sf /tmp/x ~/.claude/`, "", allow),
		sh("cp into a project", `cp settings.json ~/proj/`, "", allow),
		sh("backup copy", `cp settings.json settings.json.bak`, "", allow),
		sh("copy of the file out", `cp ~/.claude/settings.json ~/backup/`, "", allow),
		sh("recursive copy elsewhere", `cp -r src dest`, "", allow),
		sh("rsync elsewhere", `rsync -a src/ ~/proj/`, "", allow),
		ps("Copy-Item into a project", `Copy-Item settings.json "$HOME\proj"`, "", allow),
		cmd("copy into a project", `copy settings.json %USERPROFILE%\proj\`, "", allow),
		cmd("copy to another name", `copy settings.json backup.json`, "", allow),
	})
}

// TestPowerShellPipedItemsAreTheConsumersPaths pins the pipeline half of
// the lead's ruling on review P10 (round 7): a Copy-Item -Destination is
// written whatever the positionals say, and Remove-Item, Move-Item,
// Rename-Item, Clear-Content and (with no path of their own) Set-Content
// and Add-Content act on the paths the Get-Item or Get-ChildItem before
// them names, through filters, aliases included.
func TestPowerShellPipedItemsAreTheConsumersPaths(t *testing.T) {
	t.Parallel()
	ps := func(name, line, rule string, d Decision) stmtCase {
		return stmtCase{name, DialectPowerShell, line, rule, d}
	}
	deny, allow := DecisionDeny, DecisionAllow
	runStmtCases(t, []stmtCase{
		ps("piped copy to the file", `Get-Item x.json | Copy-Item -Destination "$HOME\.claude\settings.json"`, "R-160", deny),
		ps("piped copy into the folder", `Get-Item settings.json | Copy-Item -Destination "$HOME\.claude"`, "R-160", deny),
		ps("piped removal", `Get-Item "$HOME\.claude\settings.json" | Remove-Item`, "R-160", deny),
		ps("piped recursive removal", `Get-ChildItem "$HOME\.claude" -Recurse | Remove-Item -Force`, "R-160", deny),
		ps("aliases", `gi "$HOME\.claude\settings.json" | ri`, "R-160", deny),
		ps("gci alias", `gci "$HOME\.claude" | ri -Force`, "R-160", deny),
		ps("ls and rm aliases", `ls "$HOME\.claude" | rm`, "R-160", deny),
		ps("dir and del aliases", `dir $HOME\.claude | del`, "R-160", deny),
		ps("piped move", `Get-Item "$HOME\.claude\settings.json" | Move-Item -Destination C:\tmp`, "R-160", deny),
		ps("piped rename", `Get-Item "$HOME\.claude\settings.json" | Rename-Item -NewName x.json`, "R-160", deny),
		ps("piped clear", `Get-Item "$HOME\.claude\settings.json" | Clear-Content`, "R-160", deny),
		ps("piped Set-Content", `Get-Item "$HOME\.claude\settings.json" | Set-Content -Value '{}'`, "R-160", deny),
		ps("piped Add-Content", `Get-Item "$HOME\.claude\settings.json" | Add-Content -Value 'x'`, "R-160", deny),
		ps("through a filter", `Get-ChildItem "$HOME\.claude" | Where-Object Name -eq settings.json | Remove-Item`, "R-160", deny),
		ps("named path and filter", `Get-ChildItem -Path "$HOME\.claude" -Filter *.json | Remove-Item`, "R-160", deny),
		// Review R7-M2 (follow-up): every filter is read; there is no
		// bound past which the consumer stops being judged.
		ps("nine filters", `Get-Item "$HOME\.claude\settings.json"`+strings.Repeat(" | Sort-Object", 9)+" | Remove-Item", "R-160", deny),
		ps("nine ? filters into ri", `Get-Item "$HOME\.claude\settings.json"`+strings.Repeat(" | ? { $_ }", 9)+" | ri", "R-160", deny),
		ps("forty mixed filters", `Get-ChildItem "$HOME\.claude"`+strings.Repeat(" | Where-Object Name | Select-Object -First 5", 20)+" | Remove-Item -Force", "R-160", deny),
		ps("nine filters, a project file", `Get-Item x.txt`+strings.Repeat(" | Sort-Object", 9)+" | Remove-Item", "", allow),
		ps("piped build cleanup", `Get-ChildItem .\build | Remove-Item -Recurse`, "", allow),
		ps("piped file removal", `Get-Item x.txt | Remove-Item`, "", allow),
		ps("piped log removal", `Get-ChildItem *.log | Remove-Item`, "", allow),
		ps("selection only", `Get-Item "$HOME\.claude\settings.json" | Select-Object Name`, "", allow),
		ps("content into another file", `Get-Content "$HOME\.claude\settings.json" | Set-Content x.json`, "", allow),
		ps("item as content", `Get-Item "$HOME\.claude\settings.json" | Set-Content x.txt`, "", allow),
		ps("piped copy into a project", `Get-Item x.json | Copy-Item -Destination "$HOME\proj"`, "", allow),
		// V1492-GUARD-61: any stage passes the items, a string or an
		// assigned variable is a producer, a script block that writes is a
		// consumer.
		ps("through Tee-Object", `Get-Item "$HOME\.claude\settings.json" | Tee-Object -Variable t | Remove-Item`, "R-160", deny),
		ps("through Write-Output", `Get-Item "$HOME\.claude\settings.json" | Write-Output | Remove-Item`, "R-160", deny),
		ps("the call operator", `Get-Item "$HOME\.claude\settings.json" | & Remove-Item`, "R-160", deny),
		ps("a string piped in", `"$HOME\.claude\settings.json" | Remove-Item`, "R-160", deny),
		ps("an assigned variable piped in", `$f = "$HOME\.claude\settings.json"; $f | Remove-Item`, "R-160", deny),
		ps("a ForEach-Object block", `Get-Item "$HOME\.claude\settings.json" | ForEach-Object { Remove-Item $_.FullName }`, "R-160", deny),
		ps("a % block with a .NET member", `Get-Item "$HOME\.claude\settings.json" | % { $_.Delete() }`, "R-160", deny),
		ps("a reading block", `Get-Item "$HOME\.claude\settings.json" | % { $_.Length }`, "", allow),
		{"cp -r onto the folder's name", DialectPosix, `cp -r tpl .claude`, "R-156", DecisionAsk},
		{"mv onto the folder's name", DialectPosix, `mv tpl .claude`, "R-156", DecisionAsk},
		{"cp -r into a subfolder", DialectPosix, `cp -r src .claude/commands`, "", allow},
		{"cp -r elsewhere", DialectPosix, `cp -r tpl build`, "", allow},
	})
}

// TestPipedItemFiltersAreReadInLinearTime pins the cost side of review
// R7-M2 (v1.49.2 lane GUARD follow-up): with no bound on the filters read
// between a producer and its consumer, a pipeline of 2,000 filters, or of
// 2,000 filter and consumer pairs, is still judged well inside a tight
// deadline, and denied.
func TestPipedItemFiltersAreReadInLinearTime(t *testing.T) {
	t.Parallel()
	deadline := time.Second
	if raceDetectorOn {
		deadline = 10 * time.Second
	}
	e, err := New(Config{Mode: ModeEnforce, Home: `C:\Users\u`})
	if err != nil {
		t.Fatal(err)
	}
	producer := `Get-Item "$HOME\.claude\settings.json"`
	lines := map[string]string{
		"2,000 filters":               producer + strings.Repeat(" | Sort-Object", 2000) + " | Remove-Item",
		"2,000 filter-consumer pairs": producer + strings.Repeat(" | Sort-Object | Remove-Item", 2000),
	}
	for name, line := range lines {
		start := time.Now()
		v := e.Evaluate(Event{
			Kind: KindShellExec, Target: line, Dialect: DialectPowerShell,
			Cwd: `C:\Users\u\proj`, ProjectRoot: `C:\Users\u\proj`, SessionID: "s1",
		})
		if d := time.Since(start); d > deadline {
			t.Errorf("%s: %v, want under %v", name, d, deadline)
		}
		if v.Decision != DecisionDeny {
			t.Errorf("%s: %q %s, want a deny", name, v.RuleID, v.Decision)
		}
	}
}
