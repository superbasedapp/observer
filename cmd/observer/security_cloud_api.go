//go:build !sbo_omit_security && !sbo_omit_security_cloud

package main

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"runtime"
	"time"

	"github.com/marmutapp/superbased-observer/internal/seccloud"
	"github.com/marmutapp/superbased-observer/internal/seccloudapi"
	"github.com/marmutapp/superbased-observer/internal/seccloudapinet"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secsvc"
)

// security_cloud_api.go runs Observer's own read-only checks for a cloud
// Prowler does not cover (internal/seccloudapi: Hetzner Cloud, Scaleway,
// OVHcloud) through its one network seam (internal/seccloudapinet, egress
// lane security.cloud.api). The person's own key is read here, at the
// moment of the check, from their own command line config; it is handed to
// the checker and dropped when the scan returns, never stored or printed.

// cloudAPITimeout bounds one account's reads.
const cloudAPITimeout = 30 * time.Minute

// cloudKeyCap bounds a command line config file read.
const cloudKeyCap = 1 << 20

// scanAPI runs the checks of a registered account and records the result.
func (e *cloudPostureEnv) scanAPI(ctx context.Context, a seccloud.Account, rep cloudScanReport, started time.Time) (cloudScanReport, error) {
	rep.Engine = string(seccloud.EngineObserver)
	var res seccloudapi.Result
	cred, note := readCloudKey(a)
	if cred.Empty() {
		res = seccloudapi.Unread(seccloudapi.ReasonNoKey, note)
	} else {
		f, err := seccloudapinet.New(a.Endpoint)
		if err != nil {
			return rep, err
		}
		runCtx, cancel := context.WithTimeout(ctx, cloudAPITimeout)
		res, err = seccloudapi.Run(runCtx, seccloudapi.RunInput{Account: a, Credential: cred, Fetcher: f, RootHash: cloudRootHash(a.SubjectID())})
		cancel()
		if err != nil {
			return rep, err
		}
	}
	rep.Results = seccloud.Results{Checks: res.Checks, Passed: res.Passed, Failed: res.Failed, NotChecked: res.NotChecked}
	sres := secscan.Result{Findings: res.Findings, Coverage: res.Coverage, Engine: secscan.EngineIdentity{Name: seccloudapi.Driver, Version: seccloudapi.Version}}
	return e.recordPart(ctx, a, rep, sres, started, secsvc.PartOf{Of: seccloudapi.CheckOf})
}

// readCloudKey reads the account's key from the person's own command line
// config: the first config file that exists, the account's profile (or the
// active one). note says, without a value, why none was read.
func readCloudKey(a seccloud.Account) (seccloudapi.Credential, string) {
	home, _ := os.UserHomeDir()
	env := seccloudapi.ConfigEnv{Home: home, XDGConfig: os.Getenv("XDG_CONFIG_HOME"), AppData: os.Getenv("APPDATA"), GOOS: runtime.GOOS}
	for _, path := range seccloudapi.ConfigFiles(a.Provider, env) {
		f, err := os.Open(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return seccloudapi.Credential{}, "The command line config " + path + " could not be opened."
		}
		b, err := io.ReadAll(io.LimitReader(f, cloudKeyCap))
		_ = f.Close()
		if err != nil {
			return seccloudapi.Credential{}, "The command line config " + path + " could not be read."
		}
		cred, err := seccloudapi.ParseConfig(a.Provider, b, a.Profile)
		if err != nil {
			// The parser's errors name no value.
			return seccloudapi.Credential{}, "In " + path + ": " + err.Error() + "."
		}
		return cred, ""
	}
	return seccloudapi.Credential{}, seccloudapi.ErrNoConfig.Error() + "."
}
