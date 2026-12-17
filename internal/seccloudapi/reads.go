package seccloudapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/marmutapp/superbased-observer/internal/seccloud"
)

// reads.go is what the checks read: one named read per resource list, each
// GET only, each decoded into the few fields a check looks at. A read runs
// once per run however many checks need it.

// Hetzner Cloud (docs.hetzner.cloud; field names from hcloud-go's schema).
type hServer struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	PublicNet struct {
		IPv4      *struct{} `json:"ipv4"`
		IPv6      *struct{} `json:"ipv6"`
		Firewalls []struct {
			ID int64 `json:"id"`
		} `json:"firewalls"`
	} `json:"public_net"`
	Datacenter struct {
		Location struct {
			Name string `json:"name"`
		} `json:"location"`
	} `json:"datacenter"`
}

type hFirewall struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Rules []struct {
		Direction string   `json:"direction"`
		SourceIPs []string `json:"source_ips"`
		Protocol  string   `json:"protocol"`
		Port      *string  `json:"port"`
	} `json:"rules"`
	AppliedTo []json.RawMessage `json:"applied_to"`
}

type hLB struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	PublicNet struct {
		Enabled bool `json:"enabled"`
	} `json:"public_net"`
	Services []struct {
		Protocol   string `json:"protocol"`
		ListenPort int    `json:"listen_port"`
	} `json:"services"`
	Location struct {
		Name string `json:"name"`
	} `json:"location"`
}

type hCert struct {
	ID            int64             `json:"id"`
	Name          string            `json:"name"`
	NotValidAfter *time.Time        `json:"not_valid_after"`
	UsedBy        []json.RawMessage `json:"used_by"`
}

// Scaleway (www.scaleway.com/en/developers/api; field names from
// scaleway-sdk-go).
type sServer struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Zone      string    `json:"zone"`
	PublicIP  *struct{} `json:"public_ip"`
	PublicIPs []struct {
		Address string `json:"address"`
	} `json:"public_ips"`
	SecurityGroup *struct {
		ID string `json:"id"`
	} `json:"security_group"`
}

type sGroup struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Zone           string `json:"zone"`
	InboundDefault string `json:"inbound_default_policy"`
	rules          []sRule
}

type sRule struct {
	Protocol  string `json:"protocol"`
	Direction string `json:"direction"`
	Action    string `json:"action"`
	IPRange   string `json:"ip_range"`
	PortFrom  *int   `json:"dest_port_from"`
	PortTo    *int   `json:"dest_port_to"`
	Position  int    `json:"position"`
}

type sImage struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Public  bool   `json:"public"`
	Project string `json:"project"`
	Zone    string `json:"zone"`
}

type sFrontend struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	InboundPort    int      `json:"inbound_port"`
	CertificateIDs []string `json:"certificate_ids"`
	Backend        struct {
		ForwardProtocol string `json:"forward_protocol"`
	} `json:"backend"`
	lb, zone string
}

type sKey struct {
	AccessKey   string     `json:"access_key"`
	Description string     `json:"description"`
	ExpiresAt   *time.Time `json:"expires_at"`
	Managed     bool       `json:"managed"`
}

// OVHcloud (api.ovh.com console; field names from the API's own schemas).
type oCred struct {
	CredentialID int64      `json:"credentialId"`
	Status       string     `json:"status"`
	Creation     *time.Time `json:"creation"`
	LastUse      *time.Time `json:"lastUse"`
	Rules        []struct {
		Method string `json:"method"`
		Path   string `json:"path"`
	} `json:"rules"`
}

type oFrontend struct {
	FrontendID       int64   `json:"frontendId"`
	DisplayName      string  `json:"displayName"`
	Port             string  `json:"port"`
	SSL              bool    `json:"ssl"`
	Disabled         bool    `json:"disabled"`
	RedirectLocation *string `json:"redirectLocation"`
	Zone             string  `json:"zone"`
	service          string
}

type oContainer struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Region  string `json:"region"`
	project string
	public  bool
}

type oSnapshot struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Region     string `json:"region"`
	Visibility string `json:"visibility"`
	project    string
}

type oGroup struct {
	ID           string `json:"id"`
	CurrentState struct {
		Name  string `json:"name"`
		Rules []struct {
			Direction      string  `json:"direction"`
			Protocol       *string `json:"protocol"`
			PortRangeMin   *int    `json:"portRangeMin"`
			PortRangeMax   *int    `json:"portRangeMax"`
			RemoteIPPrefix *string `json:"remoteIpPrefix"`
			RemoteGroup    *struct {
				ID string `json:"id"`
			} `json:"remoteGroup"`
		} `json:"rules"`
		Location struct {
			Region string `json:"region"`
		} `json:"location"`
	} `json:"currentState"`
	project string
}

// data is what a run read.
type data struct {
	hServers   []hServer
	hFirewalls []hFirewall
	hLBs       []hLB
	hCerts     []hCert

	sOrg       string
	sServers   []sServer
	sGroups    []sGroup
	sImages    []sImage
	sFrontends []sFrontend
	sKeys      []sKey

	oProjects   []string
	oCreds      []oCred
	oFrontends  []oFrontend
	oContainers []oContainer
	oSnapshots  []oSnapshot
	oGroups     []oGroup
}

// runner runs one account's reads, each once.
type runner struct {
	ctx  context.Context
	c    *client
	a    seccloud.Account
	d    data
	done map[string]error
}

func (r *runner) need(name string) error {
	if err, ok := r.done[name]; ok {
		return err
	}
	fn, ok := readTable[name]
	if !ok {
		return fmt.Errorf("seccloudapi: no read %q", name)
	}
	err := fn(r)
	r.done[name] = err
	return err
}

// The Scaleway zones each product is offered in (scaleway-sdk-go's
// instance.API.Zones and lb.ZonedAPI.Zones).
var (
	scwInstanceZones = []string{"fr-par-1", "fr-par-2", "fr-par-3", "nl-ams-1", "nl-ams-2", "nl-ams-3", "pl-waw-1", "pl-waw-2", "pl-waw-3", "it-mil-1"}
	scwLBZones       = []string{"fr-par-1", "fr-par-2", "nl-ams-1", "nl-ams-2", "nl-ams-3", "pl-waw-1", "pl-waw-2", "pl-waw-3"}
)

// readTable names each read (set in init: a read may need another).
var readTable map[string]func(r *runner) error

func init() {
	readTable = map[string]func(r *runner) error{}
	for _, part := range []map[string]func(r *runner) error{hetznerReads(), scalewayReads(), ovhReads()} {
		for name, fn := range part {
			readTable[name] = fn
		}
	}
}

// hetznerReads are Hetzner Cloud's reads.
func hetznerReads() map[string]func(r *runner) error {
	return map[string]func(r *runner) error{
		// GET /servers, /firewalls, /load_balancers, /certificates
		// (docs.hetzner.cloud: Servers, Firewalls, Load Balancers,
		// Certificates; paged with page and per_page, meta.pagination.next_page).
		"hetzner.servers": func(r *runner) (err error) {
			r.d.hServers, err = hetznerList[hServer](r, "/servers", "servers")
			return err
		},
		"hetzner.firewalls": func(r *runner) (err error) {
			r.d.hFirewalls, err = hetznerList[hFirewall](r, "/firewalls", "firewalls")
			return err
		},
		"hetzner.load_balancers": func(r *runner) (err error) {
			r.d.hLBs, err = hetznerList[hLB](r, "/load_balancers", "load_balancers")
			return err
		},
		"hetzner.certificates": func(r *runner) (err error) {
			r.d.hCerts, err = hetznerList[hCert](r, "/certificates", "certificates")
			return err
		},
	}
}

// scalewayReads are Scaleway's reads.
func scalewayReads() map[string]func(r *runner) error {
	return map[string]func(r *runner) error{
		// GET /instance/v1/zones/{zone}/servers?project=, security_groups and
		// their rules, images (Scaleway Instance API), /lb/v1/zones/{zone}/lbs
		// ?project_id= and each one's frontends (Load Balancer API),
		// /iam/v1alpha1/api-keys?organization_id= (IAM API).
		"scaleway.servers": func(r *runner) error {
			for _, z := range scwInstanceZones {
				l, err := scwList[sServer](r, "/instance/v1/zones/"+z+"/servers?project="+esc(r.a.ID), "servers", "per_page")
				if err != nil {
					return err
				}
				r.d.sServers = append(r.d.sServers, l...)
			}
			return nil
		},
		"scaleway.security_groups": func(r *runner) error {
			for _, z := range scwInstanceZones {
				gs, err := scwList[sGroup](r, "/instance/v1/zones/"+z+"/security_groups?project="+esc(r.a.ID), "security_groups", "per_page")
				if err != nil {
					return err
				}
				for i := range gs {
					if gs[i].rules, err = scwList[sRule](r, "/instance/v1/zones/"+z+"/security_groups/"+esc(gs[i].ID)+"/rules?", "rules", "per_page"); err != nil {
						return err
					}
					gs[i].Zone = z
				}
				r.d.sGroups = append(r.d.sGroups, gs...)
			}
			return nil
		},
		"scaleway.images": func(r *runner) error {
			for _, z := range scwInstanceZones {
				l, err := scwList[sImage](r, "/instance/v1/zones/"+z+"/images?project="+esc(r.a.ID), "images", "per_page")
				if err != nil {
					return err
				}
				r.d.sImages = append(r.d.sImages, l...)
			}
			return nil
		},
		"scaleway.lb_frontends": func(r *runner) error {
			for _, z := range scwLBZones {
				lbs, err := scwList[struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				}](r, "/lb/v1/zones/"+z+"/lbs?project_id="+esc(r.a.ID), "lbs", "page_size")
				if err != nil {
					return err
				}
				for _, lb := range lbs {
					fs, err := scwList[sFrontend](r, "/lb/v1/zones/"+z+"/lbs/"+esc(lb.ID)+"/frontends?", "frontends", "page_size")
					if err != nil {
						return err
					}
					for i := range fs {
						fs[i].lb, fs[i].zone = lb.Name, z
					}
					r.d.sFrontends = append(r.d.sFrontends, fs...)
				}
			}
			return nil
		},
		"scaleway.api_keys": func(r *runner) (err error) {
			r.d.sKeys, err = scwList[sKey](r, "/iam/v1alpha1/api-keys?organization_id="+esc(r.d.sOrg), "api_keys", "per_page")
			return err
		},
	}
}

// ovhReads are OVHcloud's reads.
func ovhReads() map[string]func(r *runner) error {
	return map[string]func(r *runner) error{
		// GET /me/api/credential and each one (OVHcloud API: /me),
		// /ipLoadbalancing and each service's /http/frontend (IP Load
		// Balancing), /cloud/project, each project's /storage (and each
		// container with noObjects=true) and /snapshot (Public Cloud), and
		// /v2/publicCloud/project/{id}/securityGroup (Public Cloud v2, paged by
		// the X-Pagination-Cursor header).
		"ovh.credentials": func(r *runner) error {
			var ids []int64
			if _, err := r.c.get(r.ctx, "/me/api/credential", &ids); err != nil {
				return err
			}
			for _, id := range ids {
				var c oCred
				if _, err := r.c.get(r.ctx, fmt.Sprintf("/me/api/credential/%d", id), &c); err != nil {
					return err
				}
				r.d.oCreds = append(r.d.oCreds, c)
			}
			return nil
		},
		"ovh.iplb_frontends": func(r *runner) error {
			var services []string
			if _, err := r.c.get(r.ctx, "/ipLoadbalancing", &services); err != nil {
				return err
			}
			for _, s := range services {
				var ids []int64
				if _, err := r.c.get(r.ctx, "/ipLoadbalancing/"+esc(s)+"/http/frontend", &ids); err != nil {
					return err
				}
				for _, id := range ids {
					var f oFrontend
					if _, err := r.c.get(r.ctx, fmt.Sprintf("/ipLoadbalancing/%s/http/frontend/%d", esc(s), id), &f); err != nil {
						return err
					}
					f.service = s
					r.d.oFrontends = append(r.d.oFrontends, f)
				}
			}
			return nil
		},
		"ovh.projects": func(r *runner) error {
			_, err := r.c.get(r.ctx, "/cloud/project", &r.d.oProjects)
			return err
		},
		"ovh.containers": func(r *runner) error {
			if err := r.need("ovh.projects"); err != nil {
				return err
			}
			for _, p := range r.d.oProjects {
				var cs []oContainer
				if _, err := r.c.get(r.ctx, "/cloud/project/"+esc(p)+"/storage", &cs); err != nil {
					return err
				}
				for _, c := range cs {
					var detail struct {
						Public bool `json:"public"`
					}
					if _, err := r.c.get(r.ctx, "/cloud/project/"+esc(p)+"/storage/"+esc(c.ID)+"?noObjects=true", &detail); err != nil {
						return err
					}
					c.project, c.public = p, detail.Public
					r.d.oContainers = append(r.d.oContainers, c)
				}
			}
			return nil
		},
		"ovh.snapshots": func(r *runner) error {
			if err := r.need("ovh.projects"); err != nil {
				return err
			}
			for _, p := range r.d.oProjects {
				var ss []oSnapshot
				if _, err := r.c.get(r.ctx, "/cloud/project/"+esc(p)+"/snapshot", &ss); err != nil {
					return err
				}
				for i := range ss {
					ss[i].project = p
				}
				r.d.oSnapshots = append(r.d.oSnapshots, ss...)
			}
			return nil
		},
		"ovh.security_groups": func(r *runner) error {
			if err := r.need("ovh.projects"); err != nil {
				return err
			}
			for _, p := range r.d.oProjects {
				cursor := ""
				for i := 0; ; i++ {
					if i >= maxPages {
						return &readErr{kind: errAnswer, what: "/v2/publicCloud/project/securityGroup"}
					}
					path := "/v2/publicCloud/project/" + esc(p) + "/securityGroup"
					if cursor != "" {
						path += "?cursor=" + esc(cursor)
					}
					var gs []oGroup
					next, err := r.c.get(r.ctx, path, &gs)
					if err != nil {
						return err
					}
					for j := range gs {
						gs[j].project = p
					}
					r.d.oGroups = append(r.d.oGroups, gs...)
					if next == "" || next == cursor {
						break
					}
					cursor = next
				}
			}
			return nil
		},
	}
}

// hetznerList reads every page of a Hetzner Cloud list.
func hetznerList[T any](r *runner, path, key string) ([]T, error) {
	var out []T
	page := 1
	for i := 0; i < maxPages; i++ {
		var body map[string]json.RawMessage
		if _, err := r.c.get(r.ctx, fmt.Sprintf("%s?page=%d&per_page=50", path, page), &body); err != nil {
			return nil, err
		}
		var items []T
		if err := json.Unmarshal(body[key], &items); err != nil {
			return nil, &readErr{kind: errAnswer, what: path}
		}
		out = append(out, items...)
		var meta struct {
			Pagination struct {
				NextPage *int `json:"next_page"`
			} `json:"pagination"`
		}
		if raw, ok := body["meta"]; ok {
			_ = json.Unmarshal(raw, &meta)
		}
		if meta.Pagination.NextPage == nil || *meta.Pagination.NextPage <= page {
			return out, nil
		}
		page = *meta.Pagination.NextPage
	}
	return nil, &readErr{kind: errAnswer, what: path}
}

// scwList reads every page of a Scaleway list (page, per_page or
// page_size, and total_count).
func scwList[T any](r *runner, path, key, sizeParam string) ([]T, error) {
	var out []T
	sep := "&"
	if path[len(path)-1] == '?' {
		sep = ""
	}
	for page := 1; page <= maxPages; page++ {
		var body map[string]json.RawMessage
		if _, err := r.c.get(r.ctx, fmt.Sprintf("%s%spage=%d&%s=100", path, sep, page, sizeParam), &body); err != nil {
			return nil, err
		}
		var items []T
		if err := json.Unmarshal(body[key], &items); err != nil {
			return nil, &readErr{kind: errAnswer, what: redactQuery(path)}
		}
		var total int
		_ = json.Unmarshal(body["total_count"], &total)
		out = append(out, items...)
		if len(items) == 0 || len(out) >= total {
			return out, nil
		}
	}
	return nil, &readErr{kind: errAnswer, what: redactQuery(path)}
}

// verify checks, before any read, that the key signs in to the registered
// account; a key for another account refuses the whole run.
//
//   - OVHcloud: GET /me answers the account's nichandle (OVHcloud API /me).
//   - Scaleway: GET /account/v3/projects/{id} answers the project and its
//     organization (Account API); a key that cannot see it is for another
//     account.
//   - Hetzner Cloud: the API names no project, so a token cannot be tied to
//     one; the registration names the context, and the results are about
//     whatever project that context's token belongs to.
func (r *runner) verify() error {
	switch r.a.Provider {
	case seccloud.OVH:
		var me struct {
			Nichandle string `json:"nichandle"`
		}
		if _, err := r.c.get(r.ctx, "/me", &me); err != nil {
			return err
		}
		if !equalFold(me.Nichandle, r.a.ID) {
			return &readErr{kind: errWrongAccount, what: "/me"}
		}
	case seccloud.Scaleway:
		var p struct {
			ID             string `json:"id"`
			OrganizationID string `json:"organization_id"`
		}
		if _, err := r.c.get(r.ctx, "/account/v3/projects/"+esc(r.a.ID), &p); err != nil {
			// 404: no such project for this key. 403 is either a project of
			// another organization or a key whose policy cannot read
			// projects, so it reads "nothing read" (its words name both).
			var e *readErr
			if errors.As(err, &e) && e.status == 404 {
				return &readErr{kind: errWrongAccount, what: "/account/v3/projects"}
			}
			return err
		}
		if !equalFold(p.ID, r.a.ID) {
			return &readErr{kind: errWrongAccount, what: "/account/v3/projects"}
		}
		r.d.sOrg = p.OrganizationID
		if r.d.sOrg == "" {
			r.d.sOrg = r.c.cred.orgID
		}
	}
	return nil
}
