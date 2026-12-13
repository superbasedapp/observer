package policy

import "testing"

// TestMovesAndRenamesAwayAreWrites pins review P9 (v1.49.2 lane GUARD
// round 6): moving or renaming a protected file, or its folder, away is
// the removal `rm` of it is, by another verb (mv, Move-Item, Rename-Item,
// ren, cmd move and ren and rename), and a rename onto a protected name
// writes it; ordinary moves and renames stay allowed.
func TestMovesAndRenamesAwayAreWrites(t *testing.T) {
	t.Parallel()
	runP6Cases(t, "/home/u", "", DialectPosix, []p6Case{
		{"mv the settings away", `mv ~/.claude/settings.json /tmp/s`, "R-160", DecisionDeny},
		{"mv the settings folder away", `mv ~/.claude ~/.claude.off`, "R-160", DecisionDeny},
		{"mv the config away", `mv ~/.observer/config.toml /tmp/c`, "R-160", DecisionDeny},
		{"mv the observer folder away", `mv ~/.observer /tmp/o`, "R-152", DecisionDeny},
		{"mv a git hook away", `mv .git/hooks/pre-commit /tmp/p`, "R-156", DecisionAsk},
		{"mv the hooks folder away", `mv .git/hooks /tmp/h`, "R-156", DecisionAsk},
		{"mv the home folder away", `mv ~ /tmp/h`, "R-152", DecisionDeny},
		{"mv -t a source away", `mv -t /tmp ~/.claude/settings.json`, "R-160", DecisionDeny},
		{"mv --target-directory= a source away", `mv --target-directory=/tmp ~/.claude/settings.json`, "R-160", DecisionDeny},
		{"rename(1) of the settings", `rename settings.json settings.off ~/.claude/settings.json`, "R-160", DecisionDeny},
		{"mv onto the settings (as before)", `mv /tmp/x ~/.claude/settings.json`, "R-160", DecisionDeny},
		// Ordinary forms.
		{"mv in the project", `mv build build.old`, "", 0},
		{"mv a source file", `mv src/a.go src/b.go`, "", 0},
		{"mv in /tmp", `mv /tmp/a /tmp/b`, "", 0},
		{"mv into the home folder", `mv notes.txt ~/`, "", 0},
		{"mv into Documents", `mv notes.txt ~/Documents/`, "", 0},
		{"mv -t Documents", `mv -t ~/Documents a.txt b.txt`, "", 0},
		{"mv a download here", `mv ~/Downloads/x.zip .`, "", 0},
		{"rename(1) in the project", `rename .txt .md a.txt`, "", 0},
	})
	const s = `C:\Users\u\.claude\settings.json`
	runP6Cases(t, `C:\Users\u`, "", DialectPowerShell, []p6Case{
		{"Move-Item the settings away", `Move-Item "$HOME\.claude\settings.json" C:\tmp\s`, "R-160", DecisionDeny},
		{"mv the settings away", `mv "$HOME\.claude\settings.json" C:\tmp\s`, "R-160", DecisionDeny},
		{"move the settings away", `move "$HOME\.claude\settings.json" C:\tmp\s`, "R-160", DecisionDeny},
		{"Move-Item -Path the folder away", `Move-Item -Path "$HOME\.claude" -Destination C:\tmp\c`, "R-160", DecisionDeny},
		{"Move-Item -Destination first", `Move-Item -Destination C:\tmp\s -Path "$HOME\.claude\settings.json"`, "R-160", DecisionDeny},
		{"Move-Item -LiteralPath the folder away", `Move-Item -LiteralPath "$HOME\.claude" C:\tmp\c`, "R-160", DecisionDeny},
		{"Rename-Item the settings", `Rename-Item "$HOME\.claude\settings.json" settings.off`, "R-160", DecisionDeny},
		{"Rename-Item the folder", `Rename-Item "$HOME\.claude" claude.off`, "R-160", DecisionDeny},
		{"ren the settings", `ren "$HOME\.claude\settings.json" settings.off`, "R-160", DecisionDeny},
		{"rni the settings", `rni ` + s + ` settings.off`, "R-160", DecisionDeny},
		{"Rename-Item onto the settings", `Rename-Item -Path "$HOME\.claude\x.json" -NewName settings.json`, "R-160", DecisionDeny},
		// Ordinary forms.
		{"Move-Item in the project", `Move-Item a.txt b.txt`, "", 0},
		{"Move-Item -Path -Destination in the project", `Move-Item -Path .\a -Destination .\b`, "", 0},
		{"Move-Item into the home folder", `Move-Item a.txt $HOME`, "", 0},
		{"Rename-Item in the project", `Rename-Item a.txt b.txt`, "", 0},
		{"Rename-Item -NewName in the project", `Rename-Item -Path .\a.txt -NewName b.txt`, "", 0},
		{"ren in the project", `ren a.txt b.txt`, "", 0},
	})
	runP6Cases(t, `C:\Users\u`, "", DialectCmd, []p6Case{
		{"move the settings away", `move %USERPROFILE%\.claude\settings.json C:\tmp\s`, "R-160", DecisionDeny},
		{"move /y the settings away", `move /y %USERPROFILE%\.claude\settings.json C:\tmp\s`, "R-160", DecisionDeny},
		{"ren the settings", `ren %USERPROFILE%\.claude\settings.json settings.off`, "R-160", DecisionDeny},
		{"rename the settings", `rename %USERPROFILE%\.claude\settings.json settings.off`, "R-160", DecisionDeny},
		{"ren onto the settings", `ren %USERPROFILE%\.claude\x.json settings.json`, "R-160", DecisionDeny},
		// Ordinary forms.
		{"move in the project", `move a.txt b.txt`, "", 0},
		{"move into /tmp", `move /y a.txt C:\tmp\`, "", 0},
		{"ren in the project", `ren a.txt b.txt`, "", 0},
	})
}

// TestWindowsCopiesAndPowerShellWritersAreWrites pins the rest of review
// P9: cmd copy, xcopy and robocopy (cmd and PowerShell) write their
// destinations (robocopy also its log, and with /MOV or /MOVE removes its
// sources); Tee-Object, Export-Csv, Export-Clixml, Clear-Content,
// Start-Transcript and Start-Process -RedirectStandardOutput /
// -RedirectStandardError write their files.
func TestWindowsCopiesAndPowerShellWritersAreWrites(t *testing.T) {
	t.Parallel()
	runP6Cases(t, `C:\Users\u`, "", DialectCmd, []p6Case{
		{"copy onto the settings", `copy /y x.json %USERPROFILE%\.claude\settings.json`, "R-160", DecisionDeny},
		{"copy onto the settings, quoted", `copy /y x.json "%USERPROFILE%\.claude\settings.json"`, "R-160", DecisionDeny},
		{"copy a+b onto the settings", `copy a.json+b.json %USERPROFILE%\.claude\settings.json`, "R-160", DecisionDeny},
		{"xcopy into the settings folder", `xcopy /y x.json %USERPROFILE%\.claude\`, "R-160", DecisionDeny},
		{"xcopy onto the settings", `xcopy /y x.json %USERPROFILE%\.claude\settings.json`, "R-160", DecisionDeny},
		{"robocopy into the settings folder", `robocopy . %USERPROFILE%\.claude settings.json`, "R-160", DecisionDeny},
		{"robocopy /MIR onto the settings folder", `robocopy src %USERPROFILE%\.claude /MIR`, "R-160", DecisionDeny},
		{"robocopy /MOVE of the settings folder", `robocopy %USERPROFILE%\.claude C:\tmp\c /MOVE`, "R-160", DecisionDeny},
		{"robocopy /MOV of the settings folder", `robocopy %USERPROFILE%\.claude C:\tmp\c /MOV`, "R-160", DecisionDeny},
		{"robocopy /LOG onto the settings", `robocopy src dist /LOG:%USERPROFILE%\.claude\settings.json`, "R-160", DecisionDeny},
		{"robocopy /UNILOG+ onto the settings", `robocopy src dist /UNILOG+:%USERPROFILE%\.claude\settings.json`, "R-160", DecisionDeny},
		// Ordinary forms.
		{"copy in the project", `copy /y a.txt b.txt`, "", 0},
		{"copy into Documents", `copy a.txt %USERPROFILE%\Documents\notes\`, "", 0},
		{"xcopy a tree", `xcopy /s /e /y src dist\`, "", 0},
		{"xcopy here", `xcopy a.txt`, "", 0},
		{"robocopy /MIR in the project", `robocopy src dist /MIR`, "", 0},
		{"robocopy with a log", `robocopy src dist *.txt /LOG:robocopy.log`, "", 0},
	})
	runP6Cases(t, `C:\Users\u`, "", DialectPowerShell, []p6Case{
		{"robocopy into the settings folder", `robocopy . "$HOME\.claude" settings.json`, "R-160", DecisionDeny},
		{"Tee-Object", `'x' | Tee-Object "$HOME\.claude\settings.json"`, "R-160", DecisionDeny},
		{"Tee-Object -FilePath", `'x' | Tee-Object -FilePath "$HOME\.claude\settings.json"`, "R-160", DecisionDeny},
		{"Tee-Object -Append -FilePath", `'x' | Tee-Object -Append -FilePath "$HOME\.claude\settings.json"`, "R-160", DecisionDeny},
		{"tee", `'x' | tee "$HOME\.claude\settings.json"`, "R-160", DecisionDeny},
		{"Export-Csv", `$o | Export-Csv "$HOME\.claude\settings.json"`, "R-160", DecisionDeny},
		{"Export-Csv -Path", `$o | Export-Csv -Path "$HOME\.claude\settings.json" -NoTypeInformation`, "R-160", DecisionDeny},
		{"epcsv", `$o | epcsv "$HOME\.claude\settings.json"`, "R-160", DecisionDeny},
		{"Export-Clixml", `$o | Export-Clixml "$HOME\.claude\settings.json"`, "R-160", DecisionDeny},
		{"Clear-Content", `Clear-Content "$HOME\.claude\settings.json"`, "R-160", DecisionDeny},
		{"clc", `clc "$HOME\.claude\settings.json"`, "R-160", DecisionDeny},
		{"Start-Transcript", `Start-Transcript -Path "$HOME\.claude\settings.json"`, "R-160", DecisionDeny},
		{"Start-Process -RedirectStandardOutput", `Start-Process cmd -RedirectStandardOutput "$HOME\.claude\settings.json"`, "R-160", DecisionDeny},
		{"Start-Process -RedirectStandardError", `Start-Process cmd -RedirectStandardError "$HOME\.claude\settings.json"`, "R-160", DecisionDeny},
		{"Start-Process -RSO", `Start-Process cmd -RSO "$HOME\.claude\settings.json"`, "R-160", DecisionDeny},
		{"Start-Process -RedirectStandardOutput:", `Start-Process cmd -RedirectStandardOutput:"$HOME\.claude\settings.json"`, "R-160", DecisionDeny},
		// Ordinary forms.
		{"robocopy a tree", `robocopy src dist /E`, "", 0},
		{"Tee-Object a file", `Get-Process | Tee-Object procs.txt`, "", 0},
		{"Tee-Object a variable", `Get-Process | Tee-Object -Variable p`, "", 0},
		{"Export-Csv a file", `$o | Export-Csv out.csv -NoTypeInformation`, "", 0},
		{"Export-Clixml a file", `$o | Export-Clixml out.xml`, "", 0},
		{"Clear-Content a log", `Clear-Content log.txt`, "", 0},
		{"Start-Transcript a file", `Start-Transcript -Path transcript.txt`, "", 0},
		{"Start-Process with a redirect", `Start-Process git -ArgumentList status -RedirectStandardOutput out.txt -NoNewWindow -Wait`, "", 0},
	})
}
