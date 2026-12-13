//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxbackend"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
	"github.com/marmutapp/superbased-observer/internal/workspace"
)

// security_assess_box_rows.go is how the box assessment finds the sandbox rows
// that can run it. A row is offered by what it declares (the registry's BoxAssess
// column, backed by an optional interface of the provider seam that the run checks
// on the real client before it makes a box) and by whether this machine can use it
// (its driver is built and selected, a credential is held); the rules in
// internal/secassess then pick one. Nothing here names a backend: the production
// source walks the registered hosted drivers, and a test hands the wire its own
// rows.

// boxConn is one connection to a row's boxes: the wire client over the credential
// this machine holds, bound to the endpoint it was issued for.
type boxConn struct {
	Client sandboxremote.Client
	Cred   sandboxremote.Credential
	// Provider is the row's id (the teardown record's provider and the ledger's
	// key), Endpoint and Region what a record names.
	Provider, Endpoint, Region string
}

// boxRowDef is one sandbox row the box assessment may use.
type boxRowDef struct {
	ID, Label string
	// Remote and NetNone come from the registry row: the row's boxes run on another
	// machine, and a box with no network can be made on it.
	Remote, NetNone bool
	// Declared is the row's BoxAssess column.
	Declared sandboxbackend.BoxAssess
	// Connected: the row's driver is built and selected on this machine and a
	// credential is held (read without opening a key store); Enabled: the driver is
	// selected, credential or not.
	Connected, Enabled bool
	// NotBuilt: the row is turned on but declares no box assessment duty; it is
	// listed only so the plan can say so, and is never opened.
	NotBuilt bool
	// Iso is the one isolation class the row's boxes have ("" when the row offers
	// several, or does not say).
	Iso vocab.IsoClass
	// Caps are the row's box-minute limits (the terminals' own) and VendorMinutes
	// the shortest plan cap the vendor documents (0 for none).
	Caps          hostedSpendCaps
	VendorMinutes int
	// Several: the row's node offers several isolation classes, so a class can be
	// asked for; false leaves the choice to the node and judges the read-back.
	Several bool
	// Open builds the wire client; it is called only from a launch, an offer of
	// profiles and a plan that reads the row's saved profiles.
	Open func(ctx context.Context) (boxConn, error)
	// Setup is what the row registered for saved profiles (the zero value: none, and
	// a plan that needs them is refused with a sentence that says so).
	Setup boxSetupRow
	// CloneOffered: the row declares the clone of a remote repository as a delivery;
	// CloneHTTPSOnly: only an https address with no credential may be cloned on it.
	CloneOffered, CloneHTTPSOnly bool
}

// boxRowSource lists the rows for a config.
type boxRowSource func(cfg config.Config) []boxRowDef

// boxMinutesFor is the box lifetime a run on a row gets: the minutes the setting
// asks for, lowered by the row's own life cap and the vendor's documented plan cap,
// then by what is left of the daily box-minute limit. It returns the minutes, or
// ("", the refusal sentence) when the daily limit leaves less than a box needs.
func boxMinutesFor(asked int, caps hostedSpendCaps, vendorMinutes, used int) (int, string) {
	m := boxLifeFor(asked, caps, vendorMinutes)
	got, err := sandboxremote.PlanTimeout(m, caps.DailyBoxMinutes, used)
	if err != nil {
		left := max(caps.DailyBoxMinutes-used, 0)
		return 0, fmt.Sprintf("The daily limit of %d box minutes on this sandbox leaves %d minutes today, less than a box needs (at least %d). Raise daily_box_minutes in Terminals > Settings > Hosted sandboxes, or try again tomorrow.",
			caps.DailyBoxMinutes, left, sandboxremote.MinRunMinutes)
	}
	return got, ""
}

// boxLifeFor is the lifetime of a box that asks for the given minutes on a row: lowered
// by the row's own life cap and the vendor's documented plan cap. The daily limit is
// applied when the box is made (sandboxremote.PlanTimeout, against what is left).
func boxLifeFor(asked int, caps hostedSpendCaps, vendorMinutes int) int {
	m := asked
	if caps.LifeMinutes > 0 && m > caps.LifeMinutes {
		m = caps.LifeMinutes
	}
	if vendorMinutes > 0 && m > vendorMinutes {
		m = vendorMinutes
	}
	return m
}

// factOf is the row as the plan reads it.
func (d boxRowDef) factOf(asked, used int) dashapi.BoxRowFact {
	minutes, refused := boxMinutesFor(asked, d.Caps, d.VendorMinutes, used)
	return dashapi.BoxRowFact{
		ID: d.ID, Label: d.Label, Remote: d.Remote,
		Exec: d.Declared.Exec, Upload: d.Declared.Upload, NetNone: d.NetNone,
		NetReadBack: d.Declared.NetReadBack, IsoReadBack: d.Declared.IsoReadBack,
		Connected: d.Connected, Enabled: d.Enabled, NotBuilt: d.NotBuilt,
		IsoFixed: d.Iso != "" && d.Iso.Rank() >= 0, IsoClass: string(d.Iso), IsoRank: d.Iso.Rank(),
		Minutes: minutes, LimitRefused: refused,
		DailyMinutes: d.Caps.DailyBoxMinutes, UsedMinutes: used,
		Setup: dashapi.BoxSetup{Offered: d.Setup.Open != nil, PlaceholderPrefix: d.Setup.PlaceholderPrefix},
	}
}

// hostedBoxRows is the production row source: every hosted driver registered in
// this build whose registry row declares a box assessment duty. A row that declares
// none is never offered: when its driver is turned on it is listed as NotBuilt, with
// nothing but its name, so the plan can say it is turned on and why it cannot run
// this (its client may run commands, but nothing says it reads a box's network and
// isolation back); it is never opened.
func hostedBoxRows(cfg config.Config) []boxRowDef {
	obs, err := hostedObserverDir()
	if err != nil {
		return nil
	}
	snap := componentSnapshotForConfig(cfg)
	ids := make([]string, 0, len(hostedVendorRegs))
	for id := range hostedVendorRegs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var out []boxRowDef
	for _, id := range ids {
		reg := hostedVendorRegs[id]
		v, ok := sandboxremote.VendorFor(id)
		row, rowOK := sandboxbackend.Get(id)
		if !ok || !rowOK || v.MintedCredential {
			continue
		}
		enabled := sandboxDriverSelected(snap, reg.component)
		if row.BoxAssess == (sandboxbackend.BoxAssess{}) {
			if enabled {
				out = append(out, boxRowDef{ID: id, Label: v.Name, Enabled: true, NotBuilt: true, Open: boxRowNotBuilt})
			}
			continue
		}
		d := &hostedDriver{
			r:   &sandboxRuntime{cfg: cfg.Terminal.Sandbox, observerDir: obs},
			cfg: cfg.Terminal.Sandbox.Hosted, vendor: v, reg: reg, now: time.Now,
		}
		var iso vocab.IsoClass
		if !v.SeveralIsolations {
			iso = row.Iso.Class
		}
		out = append(out, boxRowDef{
			ID: id, Label: v.Name, Declared: row.BoxAssess,
			Remote:  row.Iso.Location == vocab.LocationRemote,
			NetNone: slices.Contains(row.Net.Egress, vocab.TierNone),
			// Selected and holding a credential; the credential is not read here.
			Connected: enabled && hostedCredentialSource(obs, v) != "", Enabled: enabled, Iso: iso,
			Caps: d.spendCaps(), VendorMinutes: v.MinLifetimeMinutes(), Several: v.SeveralIsolations,
			Open: hostedBoxOpener(cfg, obs, v, reg), Setup: boxSetupRows[id],
			CloneOffered:   slices.Contains(hostedRowModes(v), workspace.DeliveryRemoteClone),
			CloneHTTPSOnly: hostedBoxCloneHTTPSOnly(v),
		})
	}
	return out
}

// boxRowNotBuilt is the Open of a row listed only to say it cannot run this.
func boxRowNotBuilt(context.Context) (boxConn, error) {
	return boxConn{}, errors.New("this sandbox does not run the box assessment")
}

// hostedBoxOpener builds a row's client the way the terminals do: the endpoint
// the row's own config resolves, the credential read now and checked against the
// endpoint it was issued for.
func hostedBoxOpener(cfg config.Config, obs string, v sandboxremote.Vendor, reg hostedVendorReg) func(context.Context) (boxConn, error) {
	return func(context.Context) (boxConn, error) {
		pc := hostedVendorConfig(cfg.Terminal.Sandbox.Hosted, v.ID)
		region, endpoint, ok := hostedResolve(v, pc)
		if !ok {
			return boxConn{}, fmt.Errorf("%s: %s", verdictHostedRegionUnknown, hostedResolveRefusal(v, pc))
		}
		cred, err := hostedResolveCredential(obs, v)
		if err != nil {
			return boxConn{}, err
		}
		if err := sandboxremote.CheckBindingPinned(cred, v, endpoint, pc.EndpointSPKISHA256); err != nil {
			return boxConn{}, err
		}
		client, err := reg.newClient(cred, endpoint)
		if err != nil {
			return boxConn{}, err
		}
		return boxConn{Client: client, Cred: cred, Provider: v.ID, Endpoint: endpoint, Region: region}, nil
	}
}
