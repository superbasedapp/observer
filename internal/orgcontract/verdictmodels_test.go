package orgcontract

import (
	"reflect"
	"strings"
	"testing"
)

func TestVerdictModels(t *testing.T) {
	long := strings.Repeat("m", MaxVerdictModelRunes+10)
	many := make([]string, 0, MaxVerdictModels+4)
	want := make([]string, 0, MaxVerdictModels)
	for i := 0; i < MaxVerdictModels+4; i++ {
		n := "m" + string(rune('a'+i))
		many = append(many, n)
		if i < MaxVerdictModels {
			want = append(want, n)
		}
	}
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"none is an empty list, never nil", nil, []string{}},
		{"empty and blank names drop", []string{"", "  "}, []string{}},
		{"the request's model first, then the others", []string{"gpt-5-nano", "gpt-5-mini"}, []string{"gpt-5-nano", "gpt-5-mini"}},
		{"trimmed and duplicates dropped keeping the first", []string{" gpt-5-nano ", "gpt-5-nano", "b"}, []string{"gpt-5-nano", "b"}},
		{"control characters dropped", []string{"gpt\x00-5\n"}, []string{"gpt-5"}},
		{"a comma is kept", []string{"a,b"}, []string{"a,b"}},
		{"a long name is cut", []string{long}, []string{long[:MaxVerdictModelRunes]}},
		{"at most MaxVerdictModels names", many, want},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := VerdictModels(c.in...)
			if got == nil || !reflect.DeepEqual(got, c.want) {
				t.Fatalf("VerdictModels(%q) = %#v, want %#v", c.in, got, c.want)
			}
		})
	}
}

func TestEncodeDecodeVerdictModels(t *testing.T) {
	cases := []struct {
		name    string
		in      []string
		encoded string
	}{
		{"none", nil, "[]"},
		{"one", []string{"gpt-5-nano"}, `["gpt-5-nano"]`},
		{"bounded before encoding", []string{" a ", "a", "b,c"}, `["a","b,c"]`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			enc := EncodeVerdictModels(c.in)
			if enc != c.encoded {
				t.Fatalf("EncodeVerdictModels(%q) = %s, want %s", c.in, enc, c.encoded)
			}
			if got := DecodeVerdictModels(enc); !reflect.DeepEqual(got, VerdictModels(c.in...)) {
				t.Fatalf("DecodeVerdictModels(%s) = %#v", enc, got)
			}
		})
	}
	for _, bad := range []string{"", "x", "{}", "null"} {
		if got := DecodeVerdictModels(bad); got == nil || len(got) != 0 {
			t.Fatalf("DecodeVerdictModels(%q) = %#v, want []", bad, got)
		}
	}
}
