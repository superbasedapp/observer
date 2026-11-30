// Package pasvc composes the platform setup assistant's meter on a pooled org
// server (wave 4 lane W4-ASSIST-B): it turns the host's inputs into the
// platformassistant.Meter the chat turn calls, and converts between the
// meter's types and the harness bridge's.
//
//   - New builds the Meter from the [platform.assistant] config, the host's
//     availability (orgavail.Service: the verified envelope's assistant row,
//     each org's resolution and its org_controls) and the ledger
//     (pastore.Ledger on the host login). The settings in force are the
//     config overlaid by the envelope's assistant row; an org is entitled
//     when its plan holds org.assistant and sets assistant.questions_monthly;
//     the kill switch is the envelope row's enabled=false, the org_controls
//     inference control on route "assistant" (off or paused, for the org or
//     every org) and the org.assistant component not active for the org.
//   - The key: the org server never sees it, nor its file. The harness
//     gateway reads it from its own mount (GATEWAY_PLATFORM_KEY_FILE) and
//     reports on /healthz whether it holds a usable key of the kind and
//     whether the agent takes the platform credential
//     (harness.PlatformReadiness); a gateway that cannot say so is
//     unavailable, so no question is spent on it. A pooled host with no
//     verified availability envelope fails closed too.
//   - Descriptor is the bridge descriptor a reserved turn sends (credential
//     "platform", report_usage on, the hold's bounds, rounds and effort), and
//     UsageFrom the meter's Usage of the answer's reported usage.
//
// The lead wires it at the wave 4 merge: the chat turn's TurnMeter (lane A)
// is the Meter this package returns.
package pasvc
