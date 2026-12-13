package policy

import "testing"

// TestPowerShellDotNetWriteIsAWrite pins review P7 (v1.49.2 lane GUARD
// round 5, the lead's ruling: fix now, the class of P6): a static [IO.File]
// write and a WebClient download to a file write their file operand, judged
// by the same rows as Set-Content or `cp x FILE`, when the operand is
// literal or home-based.
func TestPowerShellDotNetWriteIsAWrite(t *testing.T) {
	t.Parallel()
	const home = `C:\Users\u`
	const url = `'https://example.com/x'`
	runP6Cases(t, home, "", DialectPowerShell, []p6Case{
		// The review's three lines.
		{"WriteAllText $HOME", `[IO.File]::WriteAllText("$HOME\.claude\settings.json", '{}')`, "R-160", DecisionDeny},
		{"Copy onto $HOME", `[IO.File]::Copy('x.json', "$HOME\.claude\settings.json", $true)`, "R-160", DecisionDeny},
		{"WebClient DownloadFile", `(New-Object Net.WebClient).DownloadFile(` + url + `, "$HOME\.claude\settings.json")`, "R-160", DecisionDeny},
		// The other writers and spellings.
		{"System namespace, literal path", `[System.IO.File]::WriteAllText('C:\Users\u\.claude\settings.json', '{}')`, "R-160", DecisionDeny},
		{"lower case, $env:USERPROFILE", `[io.file]::writealllines("$env:USERPROFILE\.observer\config.toml", @('x'))`, "R-160", DecisionDeny},
		{"${env:USERPROFILE}", `[IO.File]::WriteAllText("${env:USERPROFILE}\.observer\config.toml", 'x')`, "R-160", DecisionDeny},
		{"WriteAllBytes authorized_keys", `[IO.File]::WriteAllBytes("$HOME\.ssh\authorized_keys", $b)`, "R-152", DecisionDeny},
		{"AppendAllText", `[IO.File]::AppendAllText("$HOME\.claude\settings.json", 'x')`, "R-160", DecisionDeny},
		{"AppendAllLines", `[IO.File]::AppendAllLines("$HOME\.claude\settings.json", [string[]]@('x'))`, "R-160", DecisionDeny},
		{"Create", `[IO.File]::Create("$HOME\.claude\settings.json").Close()`, "R-160", DecisionDeny},
		{"CreateText", `$w = [IO.File]::CreateText("$HOME\.claude\settings.json"); $w.Write('{}'); $w.Close()`, "R-160", DecisionDeny},
		{"AppendText", `[IO.File]::AppendText("$HOME\.observer\config.toml").Close()`, "R-160", DecisionDeny},
		{"OpenWrite", `[IO.File]::OpenWrite("$HOME\.claude\settings.json").Close()`, "R-160", DecisionDeny},
		{"Open (access not read)", `[IO.File]::Open("$HOME\.claude\settings.json", 'Create').Close()`, "R-160", DecisionDeny},
		{"Move onto", `[IO.File]::Move('x.json', "$HOME\.claude\settings.json")`, "R-160", DecisionDeny},
		{"Move away", `[IO.File]::Move("$HOME\.claude\settings.json", 'C:\tmp\s.json')`, "R-160", DecisionDeny},
		{"Replace", `[IO.File]::Replace('x.json', "$HOME\.claude\settings.json", 'b.bak')`, "R-160", DecisionDeny},
		{"WebClient in a variable", `$wc = New-Object System.Net.WebClient; $wc.DownloadFile($u, 'C:\Users\u\.observer\config.toml')`, "R-160", DecisionDeny},
		{"DownloadFileAsync", `[Net.WebClient]::new().DownloadFileAsync([uri]` + url + `, "$HOME\.claude\settings.json")`, "R-160", DecisionDeny},
		{"DownloadFileTaskAsync, ~", `(New-Object Net.WebClient).DownloadFileTaskAsync($u, '~\.claude\settings.json')`, "R-160", DecisionDeny},
		{"relative project settings", `[IO.File]::WriteAllText('.claude\settings.json', '{}')`, "R-160", DecisionDeny},
		{"through pwsh -c", `pwsh -c "[IO.File]::WriteAllText('C:\Users\u\.claude\settings.json','{}')"`, "R-160", DecisionDeny},
		// Ordinary .NET calls. (A .NET read of a protected file, such as
		// [IO.File]::ReadAllText on the Claude Code settings, was already
		// denied by R-160's inline-script row and stays so.)
		{"write a work file", `[IO.File]::WriteAllText('C:\work\out.txt', 'x')`, "", DecisionAllow},
		{"variable path (not read)", `[IO.File]::WriteAllText("$PWD\build\out.txt", 'x')`, "", DecisionAllow},
		{"read a work file", `[IO.File]::ReadAllText('C:\work\in.txt')`, "", DecisionAllow},
		{"OpenRead a work file", `[IO.File]::OpenRead('C:\work\in.txt').Close()`, "", DecisionAllow},
		{"copy between work files", `[IO.File]::Copy('C:\work\a.txt', 'C:\work\b.txt', $true)`, "", DecisionAllow},
		{"move between work files", `[IO.File]::Move('C:\work\a.txt', 'C:\work\b.txt')`, "", DecisionAllow},
		{"download to a work file", `(New-Object Net.WebClient).DownloadFile(` + url + `, 'C:\work\x.zip')`, "", DecisionAllow},
		{"DownloadString", `(New-Object Net.WebClient).DownloadString(` + url + `)`, "", DecisionAllow},
	})
}
