//go:build !sbo_omit_integration_mcp_server && !sbo_omit_org_update

package main

// mcp_nodestatus_update.go answers get_node_status's update topic where the
// update component is compiled: the report `observer update status --json`
// prints, read locally (buildUpdateStatus opens no connection).
func init() {
	nodeStatusUpdateReport = func() (any, error) { return buildUpdateStatus() }
}
