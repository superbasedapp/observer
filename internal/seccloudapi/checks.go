package seccloudapi

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/seccloud"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
)

// checks.go is the check table: one row per check, walked in order. A row
// names the reads it needs; when any of them fails the check is not
// checked (never clean) and its older findings stay open.

// hit is one resource a check found.
type hit struct {
	// id, name and region locate the resource; part tells two hits on the
	// same resource apart (a port).
	id, name, region, part string
	// detail is what the finding says beyond the check's own words.
	detail string
}

// check is one row.
type check struct {
	id       string
	provider seccloud.Provider
	severity secfinding.Severity
	reads    []string
	// what says what was found, of a resource ("%s" is where).
	what string
	fix  string
	eval func(d *data, now time.Time) []hit
}

// adminPorts are the ports a check reports open to the whole internet:
// remote logins and databases.
var adminPorts = []struct {
	port int
	name string
}{
	{22, "SSH"},
	{3389, "Remote Desktop"},
	{3306, "MySQL"},
	{5432, "PostgreSQL"},
	{6379, "Redis"},
	{27017, "MongoDB"},
	{9200, "Elasticsearch"},
}

// anywhere reports whether a source range is the whole internet.
func anywhere(cidr string) bool {
	switch strings.TrimSpace(cidr) {
	case "0.0.0.0/0", "::/0":
		return true
	}
	return false
}

// portRange reads "22", "80-85" or "any" (nil: every port).
func portRange(p *string) (lo, hi int, ok bool) {
	if p == nil || *p == "" || strings.EqualFold(*p, "any") {
		return 1, 65535, true
	}
	a, b, isRange := strings.Cut(*p, "-")
	lo, err1 := strconv.Atoi(strings.TrimSpace(a))
	hi = lo
	var err2 error
	if isRange {
		hi, err2 = strconv.Atoi(strings.TrimSpace(b))
	}
	return lo, hi, err1 == nil && err2 == nil
}

// intRange reads an optional from/to pair (nil or zero: every port).
func intRange(from, to *int) (int, int) {
	lo, hi := 1, 65535
	if from != nil && *from > 0 {
		lo = *from
		hi = *from
	}
	if to != nil && *to > 0 {
		hi = *to
	}
	return lo, hi
}

// openPorts are the admin ports in [lo, hi].
func openPorts(lo, hi int) []int {
	var out []int
	for _, p := range adminPorts {
		if p.port >= lo && p.port <= hi {
			out = append(out, p.port)
		}
	}
	return out
}

func portName(port int) string {
	for _, p := range adminPorts {
		if p.port == port {
			return fmt.Sprintf("%d (%s)", port, p.name)
		}
	}
	return strconv.Itoa(port)
}

var (
	high   = policy.FindingSeverityHigh
	medium = policy.FindingSeverityMedium
	low    = policy.FindingSeverityLow
)

// unusedFor is how long an OVHcloud key may go unused before it is
// reported.
const unusedFor = 90 * 24 * time.Hour

// expiringWithin is how close to its end a used certificate is reported.
const expiringWithin = 14 * 24 * time.Hour

var checks = []check{
	// Hetzner Cloud.
	{
		// Servers: public_net.ipv4/ipv6 and public_net.firewalls (Hetzner
		// Cloud API, Servers). With no firewall a server takes traffic on
		// every port; Hetzner Cloud filters nothing by default.
		id: "hetzner.server_no_firewall", provider: seccloud.Hetzner, severity: medium, reads: []string{"hetzner.servers"},
		what: "The server %s has a public address and no firewall, so every port it listens on is open to the internet.",
		fix:  "Apply a Hetzner Cloud firewall to the server (Console, Firewalls) that allows only the ports it serves, then check again.",
		eval: func(d *data, _ time.Time) (out []hit) {
			for _, s := range d.hServers {
				if (s.PublicNet.IPv4 != nil || s.PublicNet.IPv6 != nil) && len(s.PublicNet.Firewalls) == 0 {
					out = append(out, hit{id: strconv.FormatInt(s.ID, 10), name: s.Name, region: s.Datacenter.Location.Name})
				}
			}
			return out
		},
	},
	{
		// Firewalls: rules[].direction, protocol, port and source_ips, and
		// applied_to (Hetzner Cloud API, Firewalls). An applied firewall
		// drops what no "in" rule allows.
		id: "hetzner.firewall_admin_port_open", provider: seccloud.Hetzner, severity: high, reads: []string{"hetzner.firewalls"},
		what: "The firewall %s lets the whole internet (0.0.0.0/0 or ::/0) reach a remote-login or database port.",
		fix:  "Narrow the rule's source to the addresses that need it (or remove the rule), then check again.",
		eval: func(d *data, _ time.Time) (out []hit) {
			for _, f := range d.hFirewalls {
				if len(f.AppliedTo) == 0 {
					continue
				}
				seen := map[int]bool{}
				for _, r := range f.Rules {
					if r.Direction != "in" || r.Protocol != "tcp" || !anyAnywhere(r.SourceIPs) {
						continue
					}
					lo, hi, ok := portRange(r.Port)
					if !ok {
						continue
					}
					for _, p := range openPorts(lo, hi) {
						if !seen[p] {
							seen[p] = true
							out = append(out, hit{id: strconv.FormatInt(f.ID, 10), name: f.Name, part: strconv.Itoa(p), detail: "port " + portName(p)})
						}
					}
				}
			}
			return out
		},
	},
	{
		// Load Balancers: public_net.enabled and services[].protocol
		// (http, https or tcp) (Hetzner Cloud API, Load Balancers).
		id: "hetzner.load_balancer_plain_http", provider: seccloud.Hetzner, severity: medium, reads: []string{"hetzner.load_balancers"},
		what: "The load balancer %s serves plain HTTP to the internet.",
		fix:  "Change the service to https with a certificate (and redirect HTTP to HTTPS), then check again.",
		eval: func(d *data, _ time.Time) (out []hit) {
			for _, lb := range d.hLBs {
				if !lb.PublicNet.Enabled {
					continue
				}
				for _, s := range lb.Services {
					if s.Protocol == "http" {
						out = append(out, hit{id: strconv.FormatInt(lb.ID, 10), name: lb.Name, region: lb.Location.Name, part: strconv.Itoa(s.ListenPort), detail: "port " + strconv.Itoa(s.ListenPort)})
					}
				}
			}
			return out
		},
	},
	{
		// Certificates: not_valid_after and used_by (Hetzner Cloud API,
		// Certificates).
		id: "hetzner.certificate_expiring", provider: seccloud.Hetzner, severity: low, reads: []string{"hetzner.certificates"},
		what: "The certificate %s is in use and ends within 14 days (or has ended).",
		fix:  "Renew or replace the certificate on the load balancer, then check again.",
		eval: func(d *data, now time.Time) (out []hit) {
			for _, c := range d.hCerts {
				if len(c.UsedBy) > 0 && c.NotValidAfter != nil && c.NotValidAfter.Before(now.Add(expiringWithin)) {
					out = append(out, hit{id: strconv.FormatInt(c.ID, 10), name: c.Name, detail: "ends " + c.NotValidAfter.UTC().Format("2006-01-02")})
				}
			}
			return out
		},
	},

	// Scaleway.
	{
		// Instance servers' public_ip(s) and security_group, the group's
		// inbound_default_policy and its rules (action, direction,
		// protocol, ip_range, dest_port_from/to, position) (Scaleway
		// Instance API). Rules apply by position; the default policy
		// decides what no rule matches.
		id: "scaleway.security_group_admin_port_open", provider: seccloud.Scaleway, severity: high, reads: []string{"scaleway.servers", "scaleway.security_groups"},
		what: "The security group %s, on a server with a public address, lets the whole internet reach a remote-login or database port.",
		fix:  "Add a drop rule for the port (or set the inbound default to drop and accept only what the server serves), then check again.",
		eval: func(d *data, _ time.Time) (out []hit) {
			public := map[string]bool{}
			for _, s := range d.sServers {
				if s.SecurityGroup != nil && (s.PublicIP != nil || len(s.PublicIPs) > 0) {
					public[s.Zone+"/"+s.SecurityGroup.ID] = true
				}
			}
			for _, g := range d.sGroups {
				if !public[g.Zone+"/"+g.ID] {
					continue
				}
				for _, ap := range adminPorts {
					if scwOpen(g, ap.port) {
						out = append(out, hit{id: g.ID, name: g.Name, region: g.Zone, part: strconv.Itoa(ap.port), detail: "port " + portName(ap.port)})
					}
				}
			}
			return out
		},
	},
	{
		// Instance images: public and project (Scaleway Instance API).
		id: "scaleway.image_public", provider: seccloud.Scaleway, severity: high, reads: []string{"scaleway.images"},
		what: "The image %s is public: any Scaleway user can start a server from it, and read what it holds.",
		fix:  "Make the image private (or delete it), then check again.",
		eval: func(d *data, _ time.Time) (out []hit) {
			for _, im := range d.sImages {
				if im.Public {
					out = append(out, hit{id: im.ID, name: im.Name, region: im.Zone})
				}
			}
			return out
		},
	},
	{
		// Load Balancer frontends: certificate_ids and the backend's
		// forward_protocol (Scaleway Load Balancer API).
		id: "scaleway.load_balancer_plain_http", provider: seccloud.Scaleway, severity: medium, reads: []string{"scaleway.lb_frontends"},
		what: "The load balancer frontend %s serves plain HTTP: its backend speaks HTTP and it has no certificate.",
		fix:  "Add a certificate to the frontend (and redirect HTTP to HTTPS), then check again.",
		eval: func(d *data, _ time.Time) (out []hit) {
			for _, f := range d.sFrontends {
				if strings.EqualFold(f.Backend.ForwardProtocol, "http") && len(f.CertificateIDs) == 0 {
					out = append(out, hit{id: f.ID, name: f.lb + " " + f.Name, region: f.zone, detail: "port " + strconv.Itoa(f.InboundPort)})
				}
			}
			return out
		},
	},
	{
		// IAM API keys: expires_at and managed (Scaleway IAM API). Needs
		// IAMReadOnly on the organization.
		id: "scaleway.api_key_no_expiry", provider: seccloud.Scaleway, severity: low, reads: []string{"scaleway.api_keys"},
		what: "The API key %s in the project's organization never expires.",
		fix:  "Replace it with a key that has an expiry date, then check again.",
		eval: func(d *data, _ time.Time) (out []hit) {
			for _, k := range d.sKeys {
				if !k.Managed && k.ExpiresAt == nil {
					out = append(out, hit{id: k.AccessKey, name: k.Description})
				}
			}
			return out
		},
	},

	// OVHcloud.
	{
		// /me/api/credential/{id}: status and rules[].method/path (OVHcloud
		// API, /me). A rule with a write method on /* lets the key change
		// anything in the account.
		id: "ovh.api_key_full_write", provider: seccloud.OVH, severity: medium, reads: []string{"ovh.credentials"},
		what: "The API key %s may change anything in the account (a write method on /*).",
		fix:  "Delete the key, or replace it with one limited to the paths and methods its use needs, then check again.",
		eval: func(d *data, _ time.Time) (out []hit) {
			for _, c := range d.oCreds {
				if c.Status != "validated" {
					continue
				}
				for _, r := range c.Rules {
					if r.Path == "/*" && r.Method != "GET" {
						out = append(out, hit{id: strconv.FormatInt(c.CredentialID, 10), name: "credential " + strconv.FormatInt(c.CredentialID, 10)})
						break
					}
				}
			}
			return out
		},
	},
	{
		// /me/api/credential/{id}: status, creation and lastUse (OVHcloud
		// API, /me).
		id: "ovh.api_key_unused", provider: seccloud.OVH, severity: low, reads: []string{"ovh.credentials"},
		what: "The API key %s has not been used for 90 days.",
		fix:  "Delete the key if nothing uses it, then check again.",
		eval: func(d *data, now time.Time) (out []hit) {
			for _, c := range d.oCreds {
				if c.Status != "validated" {
					continue
				}
				last := c.LastUse
				if last == nil {
					last = c.Creation
				}
				if last != nil && last.Before(now.Add(-unusedFor)) {
					out = append(out, hit{id: strconv.FormatInt(c.CredentialID, 10), name: "credential " + strconv.FormatInt(c.CredentialID, 10)})
				}
			}
			return out
		},
	},
	{
		// /ipLoadbalancing/{service}/http/frontend/{id}: ssl, disabled and
		// redirectLocation (OVHcloud API, IP Load Balancing).
		id: "ovh.load_balancer_plain_http", provider: seccloud.OVH, severity: medium, reads: []string{"ovh.iplb_frontends"},
		what: "The load balancer frontend %s serves plain HTTP and does not redirect to HTTPS.",
		fix:  "Turn on SSL for the frontend, or set it to redirect to HTTPS, then check again.",
		eval: func(d *data, _ time.Time) (out []hit) {
			for _, f := range d.oFrontends {
				if f.SSL || f.Disabled || (f.RedirectLocation != nil && *f.RedirectLocation != "") {
					continue
				}
				out = append(out, hit{id: f.service + "/" + strconv.FormatInt(f.FrontendID, 10), name: f.service + " " + f.DisplayName, region: f.Zone, detail: "port " + f.Port})
			}
			return out
		},
	},
	{
		// /cloud/project/{p}/storage/{id}?noObjects=true: public (OVHcloud
		// API, Public Cloud Object Storage containers).
		id: "ovh.storage_container_public", provider: seccloud.OVH, severity: high, reads: []string{"ovh.containers"},
		what: "The storage container %s is public: anyone can read its objects.",
		fix:  "Make the container private, then check again.",
		eval: func(d *data, _ time.Time) (out []hit) {
			for _, c := range d.oContainers {
				if c.public {
					out = append(out, hit{id: c.project + "/" + c.ID, name: c.Name, region: c.Region})
				}
			}
			return out
		},
	},
	{
		// /cloud/project/{p}/snapshot: visibility (OVHcloud API, Public
		// Cloud images).
		id: "ovh.snapshot_public", provider: seccloud.OVH, severity: high, reads: []string{"ovh.snapshots"},
		what: "The snapshot %s is public: other OVHcloud users can start a server from it, and read what it holds.",
		fix:  "Make the snapshot private, then check again.",
		eval: func(d *data, _ time.Time) (out []hit) {
			for _, s := range d.oSnapshots {
				if strings.EqualFold(s.Visibility, "public") {
					out = append(out, hit{id: s.project + "/" + s.ID, name: s.Name, region: s.Region})
				}
			}
			return out
		},
	},
	{
		// /v2/publicCloud/project/{p}/securityGroup: currentState.rules[]
		// direction, protocol, portRangeMin/Max, remoteIpPrefix and
		// remoteGroup (OVHcloud API v2, Public Cloud security groups). An
		// empty prefix with no remote group is any source. The API does not
		// say which instances use a group.
		id: "ovh.security_group_admin_port_open", provider: seccloud.OVH, severity: medium, reads: []string{"ovh.security_groups"},
		what: "The security group %s lets the whole internet reach a remote-login or database port (on any instance that uses it).",
		fix:  "Narrow the rule's remote prefix to the addresses that need it (or remove it), then check again.",
		eval: func(d *data, _ time.Time) (out []hit) {
			for _, g := range d.oGroups {
				seen := map[int]bool{}
				for _, r := range g.CurrentState.Rules {
					if r.Direction != "INGRESS" || (r.Protocol != nil && *r.Protocol != "TCP") {
						continue
					}
					open := r.RemoteGroup == nil && (r.RemoteIPPrefix == nil || *r.RemoteIPPrefix == "")
					if r.RemoteIPPrefix != nil && anywhere(*r.RemoteIPPrefix) {
						open = true
					}
					if !open {
						continue
					}
					lo, hi := intRange(r.PortRangeMin, r.PortRangeMax)
					for _, p := range openPorts(lo, hi) {
						if !seen[p] {
							seen[p] = true
							out = append(out, hit{id: g.project + "/" + g.ID, name: g.CurrentState.Name, region: g.CurrentState.Location.Region, part: strconv.Itoa(p), detail: "port " + portName(p)})
						}
					}
				}
			}
			return out
		},
	},
}

func anyAnywhere(cidrs []string) bool {
	for _, c := range cidrs {
		if anywhere(c) {
			return true
		}
	}
	return false
}

// scwOpen reports whether a Scaleway security group lets the whole internet
// reach port over TCP: the first inbound rule by position whose range is
// the whole internet and that covers the port decides; with none, the
// inbound default policy does. A rule for a narrower range does not open
// the port to everyone and is passed over.
func scwOpen(g sGroup, port int) bool {
	best := -1
	action := g.InboundDefault
	for _, r := range g.rules {
		if r.Direction != "inbound" || !anywhere(r.IPRange) || (r.Protocol != "TCP" && r.Protocol != "ANY") {
			continue
		}
		lo, hi := intRange(r.PortFrom, r.PortTo)
		if port < lo || port > hi {
			continue
		}
		if best < 0 || r.Position < best {
			best, action = r.Position, r.Action
		}
	}
	return action == "accept"
}
