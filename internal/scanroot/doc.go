// Package scanroot decides what a folder a person asks to scan becomes: the
// one rule the dashboard's "Scan a folder" and `observer security scan DIR`
// share, so neither turns the home folder, a filesystem root or a subfolder
// of a project into a project of its own.
//
// The folder is first resolved (symlinks, absolute) by the caller, which also
// passes the git working tree containing it and the projects already known.
// Decide then walks an ordered rule table: a filesystem root or the home
// folder is scanned at most once and never recorded; a folder inside a known
// project or a git working tree is scanned as that project; any other folder
// is its own project.
//
// It also owns which folders inside a project are other checkouts, left out
// of every scan of it (checkouts.go): a linked git worktree is left out, a
// submodule stays in. OtherCheckouts walks an fs.FS the caller opens.
// Pure: no os, git or database access.
package scanroot
