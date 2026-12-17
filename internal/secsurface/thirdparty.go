package secsurface

import "strings"

// service is one name suffix that belongs to someone else's service: a
// shop, a CDN or a hosting platform. A host whose DNS points under it is
// listed and not checked: the traffic would land on that company's servers,
// not the person's.
type service struct {
	suffix   string
	provider string
}

// labelled is a shared service whose names carry a region in the middle
// (bucket.s3-website.fr-par.scw.cloud): a target under suffix matches only
// when label is one whole DNS label left of it, so the rest of the
// provider's domain, where a server's own name may live, is not taken.
type labelled struct {
	service
	label string
}

// services is the table, matched on the CNAME targets of a host.
var services = []service{
	{"myshopify.com", "Shopify"},
	{"shops.myshopify.com", "Shopify"},
	{"squarespace.com", "Squarespace"},
	{"wixdns.net", "Wix"},
	{"webflow.io", "Webflow"},
	{"proxy-ssl.webflow.com", "Webflow"},
	{"github.io", "GitHub Pages"},
	{"netlify.app", "Netlify"},
	{"netlify.com", "Netlify"},
	{"vercel-dns.com", "Vercel"},
	{"vercel.app", "Vercel"},
	{"herokuapp.com", "Heroku"},
	{"herokudns.com", "Heroku"},
	{"pages.dev", "Cloudflare Pages"},
	{"workers.dev", "Cloudflare Workers"},
	{"cloudfront.net", "Amazon CloudFront"},
	{"amazonaws.com", "Amazon Web Services"},
	{"elasticbeanstalk.com", "AWS Elastic Beanstalk"},
	{"azurewebsites.net", "Azure App Service"},
	{"cloudapp.net", "Azure"},
	{"cloudapp.azure.com", "Azure"},
	{"azureedge.net", "Azure CDN"},
	{"azurefd.net", "Azure Front Door"},
	{"trafficmanager.net", "Azure Traffic Manager"},
	{"blob.core.windows.net", "Azure Storage"},
	{"web.core.windows.net", "Azure Storage"},
	{"ghs.googlehosted.com", "Google"},
	{"googlehosted.com", "Google"},
	{"appspot.com", "Google App Engine"},
	{"firebaseapp.com", "Firebase"},
	{"web.app", "Firebase"},
	{"run.app", "Google Cloud Run"},
	{"fastly.net", "Fastly"},
	{"edgekey.net", "Akamai"},
	{"edgesuite.net", "Akamai"},
	{"akamaiedge.net", "Akamai"},
	{"akamaized.net", "Akamai"},
	{"zendesk.com", "Zendesk"},
	{"hubspot.net", "HubSpot"},
	{"hs-sites.com", "HubSpot"},
	{"ghost.io", "Ghost"},
	{"wordpress.com", "WordPress.com"},
	{"wpengine.com", "WP Engine"},
	{"bitbucket.io", "Bitbucket"},
	{"readthedocs.io", "Read the Docs"},
	{"gitbook.io", "GitBook"},
	{"fly.dev", "Fly.io"},
	{"onrender.com", "Render"},
	{"railway.app", "Railway"},
	{"unbouncepages.com", "Unbounce"},
	{"stspg-customer.com", "Atlassian Statuspage"},
	{"intercom.help", "Intercom"},
	{"helpscoutdocs.com", "Help Scout"},
	{"freshdesk.com", "Freshdesk"},
	{"bigcartel.com", "Big Cartel"},
	{"cargocollective.com", "Cargo"},
	{"surge.sh", "Surge"},
	{"pantheonsite.io", "Pantheon"},
	{"kinsta.cloud", "Kinsta"},
	{"svc.edge.scw.cloud", "Scaleway Edge Services"},
	{"io.cloud.ovh.net", "OVHcloud Object Storage"},
	{"hosting.ovh.net", "OVHcloud Web Hosting"},
}

// labelledServices are the region-in-the-middle shared services.
var labelledServices = []labelled{
	// Shared platforms of the clouds the Cloud check reads, each grounded
	// in the provider's own documentation or SDK; only names that land on
	// the provider's shared servers. A server's own name (Scaleway's
	// <id>.pub.instances.scw.cloud, an OVHcloud VPS) is not here and stays
	// checked.
	// Scaleway docs-content: Object Storage bucket website
	// (https://<BUCKET_NAME>.s3-website.<REGION>.scw.cloud) and virtual-hosted
	// buckets (<bucket>.s3.<region>.scw.cloud); Serverless Functions and
	// Containers (<name>.functions.fnc.<region>.scw.cloud, the CNAME target
	// of a custom domain). Edge Services (pipeline-id.svc.edge.scw.cloud)
	// is in services above.
	{service{"scw.cloud", "Scaleway Object Storage"}, "s3-website"},
	{service{"scw.cloud", "Scaleway Object Storage"}, "s3"},
	{service{"scw.cloud", "Scaleway Serverless"}, "fnc"},
	// OVHcloud docs (ovh/docs): S3 Object Storage and its static website
	// endpoint (<bucket_name>.s3-website.<region>.io.cloud.ovh.net), Swift
	// containers linked to a domain
	// ([CONTAINER].auth-[PROJECT].storage.[REGION].cloud.ovh.net), and the
	// shared Web Hosting clusters (clusterNNN.hosting.ovh.net); the first
	// and the last are in services above (no label needed).
	{service{"cloud.ovh.net", "OVHcloud Object Storage"}, "storage"},
	// Oracle Cloud oci-go-sdk Object Storage endpoint templates:
	// objectstorage.{region}.oraclecloud.com and
	// {namespace}.objectstorage.{region}.oci.customer-oci.com.
	{service{"oraclecloud.com", "Oracle Cloud Object Storage"}, "objectstorage"},
	{service{"oci.customer-oci.com", "Oracle Cloud Object Storage"}, "objectstorage"},
}

// ThirdParty reports the service a host's CNAME chain points at: the first
// target under a known service's suffix.
func ThirdParty(cnames []string) (provider, target string, ok bool) {
	for _, c := range cnames {
		c = strings.TrimSuffix(strings.ToLower(c), ".")
		for _, s := range services {
			if c == s.suffix || strings.HasSuffix(c, "."+s.suffix) {
				return s.provider, c, true
			}
		}
		for _, s := range labelledServices {
			if strings.HasSuffix(c, "."+s.suffix) && hasLabel(strings.TrimSuffix(c, s.suffix), s.label) {
				return s.provider, c, true
			}
		}
	}
	return "", "", false
}

// hasLabel reports whether label is one whole DNS label of name.
func hasLabel(name, label string) bool {
	for _, l := range strings.Split(strings.Trim(name, "."), ".") {
		if l == label {
			return true
		}
	}
	return false
}
