// Package detectorsnet is the network side of the AI gateway's external
// detectors (lane W2-EXTDET): it sends the requests the pure core
// (internal/detectors) builds, applies the credential at send time, reads a
// bounded response and records every call on the cost meter.
//
// Egress classes (each one a server egress row):
//
//   - vendor_aws: bedrock-runtime.<region>.amazonaws.com, SigV4-signed
//     (internal/vendorapi/cloudsign), through a public-only client;
//   - vendor_openai: api.openai.com, bearer key, through a public-only
//     client;
//   - customer_url: an HTTPS URL an org admin typed (an Azure resource
//     endpoint, a webhook, a custom hook), through netguard's public-only
//     dialer with no redirects, a connect and total timeout and a
//     response-size cap (review F-15);
//   - org_upstream and org_embedder: no dial here. The org's own gateway
//     upstream and embeddings are injected (Options.Upstream, Options.Embed)
//     and reached through the gateway's existing lane.
//
// A credential (Credential) is opened only here: the store keeps it sealed as
// MarshalCredential's JSON and hands it over through Options.Credentials at
// call time. No error, verdict or meter line carries a credential or
// request content; an error names the detector id and how the call ended.
// Nothing here logs.
package detectorsnet
