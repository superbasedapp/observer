package apm

import (
	"crypto/rand"
	"fmt"
	"sync"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"
)

// instanceKey tells instances of one service apart (contract
// runtime_metrics instance_attribute).
const instanceKey = "service.instance.id"

// forbiddenResourceKeys never leave the process: a command line can carry
// a secret (contract runtime_metrics forbidden_resource_attributes).
var forbiddenResourceKeys = map[attribute.Key]bool{
	"process.command":         true,
	"process.command_line":    true,
	"process.command_args":    true,
	"process.executable.path": true,
	"process.owner":           true,
}

var instanceID = sync.OnceValue(newUUID)

// newUUID is a random (version 4) UUID.
func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// withoutForbidden is res without the forbidden attributes.
func withoutForbidden(res *resource.Resource) *resource.Resource {
	attrs := make([]attribute.KeyValue, 0, res.Len())
	for _, kv := range res.Attributes() {
		if !forbiddenResourceKeys[kv.Key] {
			attrs = append(attrs, kv)
		}
	}
	return resource.NewWithAttributes(res.SchemaURL(), attrs...)
}

// exportedResource is the resource a provider built with WithResource(res)
// exports: the SDK providers merge OTEL_RESOURCE_ATTRIBUTES back in, so the
// forbidden attributes are dropped again from the merge.
func exportedResource(res *resource.Resource) *resource.Resource {
	merged, err := resource.Merge(resource.Environment(), res)
	if err != nil {
		return res
	}
	return withoutForbidden(merged)
}

// environmentForbidden reports whether OTEL_RESOURCE_ATTRIBUTES names a
// forbidden attribute (the log provider would then export it).
func environmentForbidden() bool {
	for _, kv := range resource.Environment().Attributes() {
		if forbiddenResourceKeys[kv.Key] {
			return true
		}
	}
	return false
}

// buildResource is the log and metric resource: the default detectors, the
// trace resource's attributes, service.instance.id (one per process, unless
// the app set one), and never a forbidden attribute.
func buildResource(trace []attribute.KeyValue) *resource.Resource {
	base, err := resource.Merge(resource.Default(), resource.NewSchemaless(trace...))
	if err != nil {
		base = resource.NewSchemaless(trace...)
	}
	attrs := make([]attribute.KeyValue, 0, base.Len()+1)
	hasInstance := false
	for _, kv := range base.Attributes() {
		if forbiddenResourceKeys[kv.Key] {
			continue
		}
		if kv.Key == instanceKey && kv.Value.AsString() != "" {
			hasInstance = true
		}
		attrs = append(attrs, kv)
	}
	if id := instanceID(); !hasInstance && id != "" {
		attrs = append(attrs, attribute.String(instanceKey, id))
	}
	return resource.NewWithAttributes(base.SchemaURL(), attrs...)
}
