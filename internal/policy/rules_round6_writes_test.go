package policy

import "testing"

// TestCurlExpandOutputsFilledFromVariables pins review R5-M1(a) (v1.49.2
// lane GUARD round 6, under the P6 ruling): curl's --expand- form of an
// output option fills {{name}} from --variable, so `--variable
// f=$HOME/.claude/settings.json --expand-output '{{f}}'` writes the settings
// file (on curl 8.18 it replaced it with the response). The filled value is
// read as the option's own; a reference the guard cannot fill is a write
// anywhere (deny-biased).
func TestCurlExpandOutputsFilledFromVariables(t *testing.T) {
	t.Parallel()
	const url = `https://example.com/x`
	const f = `--variable f=/home/u/.claude/settings.json `
	runP6Cases(t, "/home/u", "", DialectPosix, []p6Case{
		// The review's lines.
		{"--expand-output, home spelling", `curl --variable f=$HOME/.claude/settings.json --expand-output '{{f}}' ` + url, "R-160", DecisionDeny},
		{"--expand-output", `curl ` + f + `--expand-output '{{f}}' ` + url, "R-160", DecisionDeny},
		{"--expand-dump-header", `curl ` + f + `--expand-dump-header '{{f}}' ` + url, "R-160", DecisionDeny},
		{"--expand-cookie-jar", `curl ` + f + `--expand-cookie-jar '{{f}}' ` + url, "R-160", DecisionDeny},
		{"--expand-etag-save", `curl ` + f + `--expand-etag-save '{{f}}' ` + url, "R-160", DecisionDeny},
		{"--expand-trace", `curl ` + f + `--expand-trace '{{f}}' ` + url, "R-160", DecisionDeny},
		{"--expand-stderr", `curl ` + f + `--expand-stderr '{{f}}' ` + url, "R-160", DecisionDeny},
		{"--expand-libcurl", `curl ` + f + `--expand-libcurl '{{f}}' ` + url, "R-160", DecisionDeny},
		{"--expand-output-dir with -O", `curl --variable d=/home/u/.claude --expand-output-dir '{{d}}' -O https://example.com/settings.json`, "R-160", DecisionDeny},
		{"{{f:trim}}", `curl ` + f + `--expand-output '{{f:trim}}' ` + url, "R-160", DecisionDeny},
		{"--expand-output=", `curl ` + f + `'--expand-output={{f}}' ` + url, "R-160", DecisionDeny},
		{"imported HOME", `curl --variable %HOME --expand-output '{{HOME}}/.claude/settings.json' ` + url, "R-160", DecisionDeny},
		{"text around the reference", `curl --variable d=/home/u/.claude --expand-output '{{d}}/settings.json' ` + url, "R-160", DecisionDeny},
		{"variable set twice", `curl --variable f=out.txt --variable f=/home/u/.claude/settings.json --expand-output '{{f}}' ` + url, "R-160", DecisionDeny},
		// A reference the guard cannot fill: the first deny write row in
		// table order (R-152) stops it.
		{"variable from a file", `curl --variable f@name.txt --expand-output '{{f}}' ` + url, "R-152", DecisionDeny},
		{"variable from stdin", `echo x | curl --variable f@- --expand-output '{{f}}' ` + url, "R-152", DecisionDeny},
		{"variable the line does not set", `curl --expand-output '{{f}}' ` + url, "R-152", DecisionDeny},
		{"imported variable other than HOME", `curl --variable %OUT --expand-output '{{OUT}}' ` + url, "R-152", DecisionDeny},
		{"a function that changes the text", `curl --variable f=out.txt --expand-output '{{f:url}}' ` + url, "R-152", DecisionDeny},
		{"--expand-variable", `curl --variable a=/home/u --expand-variable 'f={{a}}/x' --expand-output '{{f}}' ` + url, "R-152", DecisionDeny},
		// Ordinary forms.
		{"variable naming a project file", `curl --variable f=build/out.txt --expand-output '{{f}}' ` + url, "", 0},
		{"escaped braces", `curl ` + f + `--expand-output '\{{f}}' ` + url, "", 0},
		{"braces without the --expand- prefix", `curl ` + f + `-o '{{f}}' ` + url, "", 0},
		{"--expand-write-out filled with plain text", `curl --variable f=x --expand-write-out '{{f}}' ` + url, "", 0},
		{"--expand-url only", `curl --variable h=example.com --expand-url 'https://{{h}}/x' -o out.txt`, "", 0},
	})
}

// TestPowerShellExtractorsAreWrites pins review R5-M1(b) (round 6, the
// extract half of the P6 ruling): Expand-Archive's destination (named,
// positional, or the current directory) and [IO.Compression.ZipFile]'s
// ExtractToDirectory write the archive's members at any depth, as `tar -x
// -C` does.
func TestPowerShellExtractorsAreWrites(t *testing.T) {
	t.Parallel()
	const home = `C:\Users\u`
	runP6Cases(t, home, "", DialectPowerShell, []p6Case{
		// The review's lines.
		{"-DestinationPath", `Expand-Archive x.zip -DestinationPath "$HOME\.claude" -Force`, "R-160", DecisionDeny},
		{"-DestinationPath home", `Expand-Archive x.zip -DestinationPath $HOME`, "R-152", DecisionDeny},
		{"positional destination", `Expand-Archive x.zip "$HOME\.claude"`, "R-160", DecisionDeny},
		{"-Dest", `Expand-Archive x.zip -Dest "$HOME\.observer"`, "R-152", DecisionDeny},
		{".git hooks", `Expand-Archive x.zip -Dest .git\hooks`, "R-156", DecisionAsk},
		{"the current directory", `Set-Location $HOME; Expand-Archive x.zip`, "R-152", DecisionDeny},
		{"ExtractToDirectory", `[IO.Compression.ZipFile]::ExtractToDirectory('x.zip', "$HOME\.claude")`, "R-160", DecisionDeny},
		// Other spellings.
		{"-Path named, destination positional", `Expand-Archive -Path x.zip "$HOME\.claude"`, "R-160", DecisionDeny},
		{"-DestinationPath:", `Expand-Archive x.zip -DestinationPath:"$HOME\.claude"`, "R-160", DecisionDeny},
		{"System namespace, overwrite", `[System.IO.Compression.ZipFile]::ExtractToDirectory('x.zip', "$HOME\.claude", $true)`, "R-160", DecisionDeny},
		{"an archive's ExtractToDirectory", `[IO.Compression.ZipFile]::OpenRead('x.zip').ExtractToDirectory("$HOME\.claude")`, "R-160", DecisionDeny},
		{"ZipFileExtensions", `[IO.Compression.ZipFileExtensions]::ExtractToDirectory($z, "$HOME\.claude")`, "R-160", DecisionDeny},
		{"an entry's ExtractToFile", `$e.ExtractToFile("$HOME\.claude\settings.json", $true)`, "R-160", DecisionDeny},
		{"CreateFromDirectory onto a protected file", `[IO.Compression.ZipFile]::CreateFromDirectory('src', "$HOME\.claude\settings.json")`, "R-160", DecisionDeny},
		// Ordinary forms.
		{"into the project", `Expand-Archive x.zip -DestinationPath build`, "", 0},
		{"the project as the current directory", `Expand-Archive x.zip`, "R-156", DecisionAsk},
		{"-LiteralPath", `Expand-Archive -LiteralPath x.zip -DestinationPath out -Force`, "", 0},
		{"ExtractToDirectory in the project", `[IO.Compression.ZipFile]::ExtractToDirectory('x.zip', 'out')`, "", 0},
		{"Compress-Archive", `Compress-Archive -Path src -DestinationPath out.zip`, "", 0},
	})
}

// TestPowerShellDotNetWritersBesideIOFile pins review R5-S2 (round 6, the
// class of V1492-GUARD-33): StreamWriter, FileStream and FileInfo write a
// file as [IO.File] does; [IO.File]::Delete and [IO.Directory]'s Delete and
// Move remove it (beside P9).
func TestPowerShellDotNetWritersBesideIOFile(t *testing.T) {
	t.Parallel()
	const home = `C:\Users\u`
	const s = `"$HOME\.claude\settings.json"`
	runP6Cases(t, home, "", DialectPowerShell, []p6Case{
		{"[IO.StreamWriter]::new", `[IO.StreamWriter]::new(` + s + `)`, "R-160", DecisionDeny},
		{"New-Object IO.StreamWriter", `New-Object IO.StreamWriter ` + s, "R-160", DecisionDeny},
		{"New-Object System.IO.StreamWriter()", `New-Object System.IO.StreamWriter(` + s + `)`, "R-160", DecisionDeny},
		{"New-Object -TypeName -ArgumentList", `New-Object -TypeName System.IO.StreamWriter -ArgumentList ` + s, "R-160", DecisionDeny},
		{"-ArgumentList before -TypeName", `New-Object -ArgumentList ` + s + ` -TypeName IO.StreamWriter`, "R-160", DecisionDeny},
		{"parenthesised New-Object", `(New-Object IO.StreamWriter ` + s + `).Close()`, "R-160", DecisionDeny},
		{"[IO.FileStream]::new", `[IO.FileStream]::new(` + s + `, 'Create')`, "R-160", DecisionDeny},
		{"[IO.FileInfo]::new().Create()", `[IO.FileInfo]::new(` + s + `).Create()`, "R-160", DecisionDeny},
		{"New-Object IO.FileInfo .Delete()", `(New-Object IO.FileInfo ` + s + `).Delete()`, "R-160", DecisionDeny},
		{"FileInfo MoveTo", `[IO.FileInfo]::new('x.txt').MoveTo(` + s + `)`, "R-160", DecisionDeny},
		{"[IO.File]::Delete", `[IO.File]::Delete(` + s + `)`, "R-160", DecisionDeny},
		{"[IO.Directory]::Move", `[IO.Directory]::Move("$HOME\.claude", "$HOME\.claude.off")`, "R-160", DecisionDeny},
		// Ordinary forms.
		{"StreamWriter to a work file", `[IO.StreamWriter]::new('C:\work\out.txt')`, "", 0},
		{"a FileInfo read", `[IO.FileInfo]::new(` + s + `).Length`, "", 0},
		{"a StreamReader", `New-Object IO.StreamReader ` + s, "", 0},
		{"FileStream in the project", `[IO.FileStream]::new('out.bin', 'Create')`, "", 0},
	})
}
