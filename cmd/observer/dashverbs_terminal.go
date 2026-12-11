package main

import "net/http"

// dashverbs_terminal.go (T10b web/CLI parity): the Terminals page, its
// settings tab and sandbox panels, and the Settings cards for setup extras,
// health and updates, as named verbs. Each row calls the very route the page
// calls (dashverbs.go), so permission, guards and JSON are the route's own.
//
// A full-object save (terminal policy, sandbox config, SSH profiles) replaces
// the whole section, as the page's Save does: pass the edited object from the
// matching `show` verb with --data. Saves that go through the config save
// pipeline take `-q dry_run=1` (preview the diff) and `-q base_etag=...`.

func init() {
	dashVerbs = append(dashVerbs,
		// Terminals page: one run's status card, attachable sessions.
		dashVerb{Path: "terminals status", Short: "Show one terminal run's live status card", Method: http.MethodGet, Route: "/api/terminal/{handle}/status", Args: []string{"handle"}},
		dashVerb{Path: "terminals attachable", Short: "List sessions a terminal can attach to (New Terminal > attach)", Method: http.MethodGet, Route: "/api/attach/sessions"},
		dashVerb{
			Path: "terminals models", Short: "List the models New Terminal offers for a tool", Method: http.MethodGet, Route: "/api/terminal/launch/models",
			Fields: []dashField{{Flag: "tool", JSON: "tool", Usage: "the tool to launch (e.g. claude-code)"}},
		},
		dashVerb{
			Path: "terminals project-policy", Short: "Show the launch policy that applies to a project folder", Method: http.MethodGet, Route: "/api/terminal/project-policy",
			Fields: []dashField{{Flag: "dir", JSON: "dir", Usage: "the project folder"}},
		},

		// First launch (launchpad consent).
		dashVerb{Path: "terminals first-launch show", Short: "Show the first-launch state (playground folder, consent)", Method: http.MethodGet, Route: "/api/terminal/first-launch"},
		dashVerb{
			Path: "terminals first-launch consent", Short: "Record the first-launch consent for a tool and folder (the launchpad's Continue)", Method: http.MethodPost, Route: "/api/terminal/first-launch",
			Args: []string{"tool"}, Destructive: true,
			Fields: []dashField{{Flag: "folder", JSON: "folder", Usage: "project folder (empty: the playground)"}, {Flag: "changes", JSON: "changes", Kind: "strings", Usage: "the previewed changes being agreed to"}},
		},

		// Guided installs record (Settings > Tools).
		dashVerb{Path: "terminals installs list", Short: "List the tools the dashboard installed (install record)", Method: http.MethodGet, Route: "/api/terminal/installs"},
		dashVerb{
			Path: "terminals installs forget", Short: "Forget an install record entry", Method: http.MethodPost, Route: "/api/terminal/installs/forget",
			Args: []string{"tool"}, Destructive: true,
			Fields: []dashField{{Flag: "record-id", JSON: "record_id", Kind: "int", Usage: "the install record id"}},
		},

		// Limits and launch policy (Terminals > settings).
		dashVerb{
			Path: "terminals limits set", Short: "Set the terminal limits (max concurrent runs, idle timeout)", Method: http.MethodPost, Route: "/api/terminal/limits",
			Destructive: true,
			Fields:      []dashField{{Flag: "max-concurrent", JSON: "max_concurrent", Kind: "int", Usage: "maximum concurrent terminals"}, {Flag: "idle-timeout", JSON: "idle_timeout", Usage: "idle timeout (e.g. 30m; empty: none)"}},
		},
		dashVerb{Path: "terminals policy show", Short: "Show the terminal launch policy", Method: http.MethodGet, Route: "/api/terminal/policy"},
		dashVerb{Path: "terminals policy set", Short: "Save the terminal launch policy (full object via --data, as `policy show` prints)", Method: http.MethodPut, Route: "/api/terminal/policy", Destructive: true, NeedsBody: true},

		// Launch tool paths (Settings > Terminal).
		dashVerb{Path: "terminals tool-paths list", Short: "Show the resolved binary path of each launchable tool", Method: http.MethodGet, Route: "/api/launch/tool-paths"},
		dashVerb{
			Path: "terminals tool-paths set", Short: `Set a tool's binary path (remove an override with --data '{"tool":"X","path":null}')`, Method: http.MethodPut, Route: "/api/launch/tool-paths",
			Args: []string{"tool", "path"}, Destructive: true,
		},

		// The project panel of a run.
		dashVerb{Path: "terminals project show", Short: "Show a run's project panel (root, branch)", Method: http.MethodGet, Route: "/api/terminal/project/{token}", Args: []string{"token"}},
		dashVerb{
			Path: "terminals project files", Short: "List files in a run's project", Method: http.MethodGet, Route: "/api/terminal/project/{token}/files", Args: []string{"token"},
			Fields: []dashField{{Flag: "path", JSON: "path", Usage: "folder inside the project"}},
		},
		dashVerb{
			Path: "terminals project file", Short: "Show one file of a run's project", Method: http.MethodGet, Route: "/api/terminal/project/{token}/file", Args: []string{"token"},
			Fields: []dashField{{Flag: "path", JSON: "path", Usage: "file inside the project"}},
		},
		dashVerb{Path: "terminals project git", Short: "Show a run's project git state", Method: http.MethodGet, Route: "/api/terminal/project/{token}/git", Args: []string{"token"}},

		// SSH profiles (Terminals > settings).
		dashVerb{Path: "terminals ssh-profiles list", Short: "List the SSH launch profiles", Method: http.MethodGet, Route: "/api/terminal/ssh/profiles"},
		dashVerb{Path: "terminals ssh-profiles set", Short: "Save the SSH launch profiles (full object via --data, as `ssh-profiles list` prints)", Method: http.MethodPut, Route: "/api/terminal/ssh/profiles", Destructive: true, NeedsBody: true},
		dashVerb{
			Path: "terminals ssh-profiles test", Short: "Test-connect an SSH profile draft", Method: http.MethodPost, Route: "/api/terminal/ssh/profiles/test",
			Args: []string{"name"},
			Fields: []dashField{
				{Flag: "host", JSON: "host"},
				{Flag: "user", JSON: "user"},
				{Flag: "port", JSON: "port", Kind: "int"},
				{Flag: "key-path", JSON: "key_path"},
				{Flag: "label", JSON: "label"},
			},
		},

		// Sandbox settings (Terminals > settings > sandbox).
		dashVerb{Path: "sandbox config show", Short: "Show the terminal sandbox settings", Method: http.MethodGet, Route: "/api/terminal/sandbox/config"},
		dashVerb{Path: "sandbox config set", Short: "Save the terminal sandbox settings (full object via --data, as `config show` prints)", Method: http.MethodPut, Route: "/api/terminal/sandbox/config", Destructive: true, NeedsBody: true},
		dashVerb{
			Path: "sandbox install-versions", Short: "List the tool versions a sandbox can install", Method: http.MethodGet, Route: "/api/terminal/sandbox/install-versions",
			Fields: []dashField{{Flag: "tool", JSON: "tool", Usage: "the tool"}},
		},
		dashVerb{Path: "sandbox strace show", Short: "Show the sandbox strace (ptrace seize) switch", Method: http.MethodGet, Route: "/api/terminal/sandbox/ptrace-seize"},
		dashVerb{
			Path: "sandbox strace set", Short: "Turn the sandbox strace (ptrace seize) switch on or off", Method: http.MethodPost, Route: "/api/terminal/sandbox/ptrace-seize",
			Destructive: true, Fields: []dashField{{Flag: "enabled", JSON: "enabled", Kind: "bool", Usage: "on (--enabled) or off (--enabled=false)"}},
		},
		dashVerb{Path: "sandbox readopt-end", Short: "End a run offered for re-adoption (its container is removed)", Method: http.MethodPost, Route: "POST /api/terminal/sandbox/readopt/end", Args: []string{"run"}, Destructive: true},

		// Hosted sandboxes panel.
		dashVerb{
			Path: "sandbox hosted workspace", Short: "Show what a hosted run would upload from a folder", Method: http.MethodGet, Route: "GET /api/terminal/sandbox/hosted/workspace",
			Fields: []dashField{{Flag: "dir", JSON: "dir", Usage: "the folder"}},
		},
		dashVerb{
			Path: "sandbox hosted key-source", Short: "Allow or stop a key source for a tool in hosted runs", Method: http.MethodPost, Route: "POST /api/terminal/sandbox/hosted/key-sources",
			Args: []string{"tool", "source"}, Destructive: true, Fields: []dashField{{Flag: "on", JSON: "on", Kind: "bool", Usage: "allow (--on) or stop (--on=false)"}},
		},

		// Returned work (Terminals > sandboxes > returns).
		dashVerb{Path: "sandbox returns list", Short: "List returned work: saved diffs and local copies", Method: http.MethodGet, Route: "GET /api/terminal/sandbox/returns"},
		dashVerb{
			Path: "sandbox returns diff", Short: "Preview a saved diff", Method: http.MethodGet, Route: "GET /api/terminal/sandbox/returns/diff",
			Args: []string{"run"},
		},
		dashVerb{Path: "sandbox returns branch", Short: "Open a saved diff as a branch", Method: http.MethodPost, Route: "POST /api/terminal/sandbox/returns/branch", Args: []string{"run"}, Destructive: true},
		dashVerb{Path: "sandbox returns remove-diff", Short: "Remove a saved diff", Method: http.MethodPost, Route: "POST /api/terminal/sandbox/returns/remove-diff", Args: []string{"run"}, Destructive: true},
		dashVerb{Path: "sandbox returns remove-copy", Short: "Remove a local copy (refused while it holds unreturned work)", Method: http.MethodPost, Route: "POST /api/terminal/sandbox/returns/remove-copy", Args: []string{"run"}, Destructive: true},
		dashVerb{Path: "sandbox returns remove-safe-copies", Short: "Remove every local copy that is safe to remove", Method: http.MethodPost, Route: "POST /api/terminal/sandbox/returns/remove-safe-copies", Destructive: true},

		// SandHold card.
		dashVerb{Path: "sandbox sandhold plan", Short: "Show the SandHold card's plan (what Use SandHold would change)", Method: http.MethodGet, Route: "GET /api/terminal/sandbox/sandhold/plan"},
		dashVerb{Path: "sandbox sandhold connect-cancel", Short: "Stop a pending SandHold connect", Method: http.MethodPost, Route: "POST /api/terminal/sandbox/sandhold/connect/cancel", Destructive: true},
		dashVerb{
			Path: "sandbox sandhold use-undo", Short: "Undo Use SandHold (the fingerprint of the change list `sandbox sandhold plan` shows)", Method: http.MethodPost, Route: "POST /api/terminal/sandbox/sandhold/use/undo",
			Args: []string{"fingerprint"}, Destructive: true,
		},

		// Settings > setup extras.
		dashVerb{Path: "setup browser status", Short: "Show the browser capture setup state", Method: http.MethodGet, Route: "/api/setup/browser"},
		dashVerb{
			Path: "setup browser install", Short: "Install browser capture (the native host)", Method: http.MethodPost, Route: "/api/setup/browser",
			Destructive: true,
			Fields:      []dashField{{Flag: "extension-id", JSON: "extension_id", Usage: "the Chromium extension id"}, {Flag: "dry-run", JSON: "dry_run", Kind: "bool", Usage: "preview only"}},
		},
		dashVerb{Path: "setup login-start status", Short: "Show whether Observer starts at login", Method: http.MethodGet, Route: "/api/setup/login-start"},
		dashVerb{
			Path: "setup login-start set", Short: "Install or remove start at login (action: install|remove)", Method: http.MethodPost, Route: "/api/setup/login-start",
			Args: []string{"action"}, Destructive: true,
			Fields: []dashField{{Flag: "dry-run", JSON: "dry_run", Kind: "bool", Usage: "preview only"}},
		},
		dashVerb{Path: "setup windows-homes list", Short: "List the Windows homes a WSL daemon can set up (cross-OS)", Method: http.MethodGet, Route: "/api/setup/windows-homes"},
		dashVerb{
			Path: "setup windows-homes apply", Short: "Set up a tool's Windows home from WSL", Method: http.MethodPost, Route: "/api/setup/windows-homes/apply",
			Args: []string{"target", "home"}, Destructive: true,
			Fields: []dashField{{Flag: "dry-run", JSON: "dry_run", Kind: "bool", Usage: "preview only"}, {Flag: "force", JSON: "force", Kind: "bool", Usage: "replace entries Observer did not write"}},
		},

		// Settings > health and updates.
		dashVerb{Path: "health failures", Short: "List recent failures (Settings > Health)", Method: http.MethodGet, Route: "/api/health/failures"},
		dashVerb{Path: "update terminal show", Short: "Show the update command the update terminal would run", Method: http.MethodGet, Route: "/api/health/update-terminal"},
		dashVerb{Path: "update terminal open", Short: "Open a setup terminal running the update command", Method: http.MethodPost, Route: "/api/health/update-terminal", Destructive: true},
		dashVerb{Path: "update auto-apply show", Short: "Show the update auto-apply setting", Method: http.MethodGet, Route: "/api/update/auto-apply"},
		dashVerb{
			Path: "update auto-apply set", Short: `Set update auto-apply (--auto-apply / --auto-apply=false; unset with --data '{"auto_apply":null}')`, Method: http.MethodPut, Route: "/api/update/auto-apply",
			Destructive: true, Fields: []dashField{{Flag: "auto-apply", JSON: "auto_apply", Kind: "bool", Usage: "apply updates automatically"}},
			NeedsBody: true,
		},
		dashVerb{
			Path: "update extension-version", Short: "Report the VS Code extension version to the update check", Method: http.MethodPost, Route: "/api/update/extension-version",
			Fields: []dashField{{Flag: "version", JSON: "version", Usage: "the extension's version (empty: none to report)"}},
		},
	)
}
