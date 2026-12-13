package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/spf13/cobra"
)

// orgConsoleCLISessionPath is the org server's pasted-cookie exchange
// (internal/orgserver/orgdevice.CLISessionPath): it answers a session of
// the same member marked as a program's.
const orgConsoleCLISessionPath = "/api/org/me/cli-session"

// orgConsoleCookieLogin is `org-console login --cookie name=value` (v1.49.2
// round 3, review R2-S3). A browser cookie is a browser's session, which
// can approve a device sign-in by sending the browser's fetch metadata; so
// the CLI does not keep it. It trades it at the org server for a sibling
// session marked as the CLI's (orgConsoleCLISessionPath), which can never
// approve one, and stores that. The browser stays signed in. An org server
// older than the exchange (404) gets the cookie stored as given, with a
// note; a cookie that is already a CLI session (409 already_cli) is stored
// as given; any other answer stores nothing.
func orgConsoleCookieLogin(cmd *cobra.Command, base, out, name, value string) error {
	conn := orgConsoleConn{base: base, cookie: &http.Cookie{Name: name, Value: value}} //nolint:gosec // G124: a request cookie the CLI sends; Secure, HttpOnly and SameSite are Set-Cookie attributes
	resp, _, err := orgConsoleCall(cmd.Context(), conn, http.MethodPost, orgConsoleCLISessionPath, []byte("{}"))
	if err != nil {
		return dashCallFailed(cmd, err)
	}
	var ans struct {
		Error      string `json:"error"`
		CookieName string `json:"cookie_name"`
		Session    string `json:"session"`
	}
	_ = json.Unmarshal(resp.Body, &ans)
	switch {
	case resp.Status == http.StatusOK:
		if !strings.HasSuffix(ans.CookieName, "sbo_org_session") || ans.Session == "" {
			fmt.Fprintln(cmd.ErrOrStderr(), "observer: the org server's answer has no console session; nothing stored")
			return exitErr(dashExitFailed)
		}
		if err := writeOrgConsoleSession(cmd, out, ans.CookieName, ans.Session, base, orgConsoleViaCookieCLI); err != nil {
			return err
		}
		fmt.Fprintln(cmd.ErrOrStderr(), "the org server gave this CLI a session of its own; your browser stays signed in")
		return nil
	case resp.Status == http.StatusConflict && ans.Error == "already_cli":
		return writeOrgConsoleSession(cmd, out, name, value, base, orgConsoleViaCookieCLI)
	case resp.Status == http.StatusNotFound:
		fmt.Fprintln(cmd.ErrOrStderr(), "observer: this org server cannot give the CLI a session of its own (an older server), so the browser's cookie is stored as given; on that server it can approve a CLI sign-in, so prefer --device")
		return writeOrgConsoleSession(cmd, out, name, value, base, orgConsoleViaCookie)
	}
	fmt.Fprintln(cmd.ErrOrStderr(), "observer: the org server did not take the cookie; nothing stored")
	return dashPrintFrom(cmd, resp, "", "the org server")
}
