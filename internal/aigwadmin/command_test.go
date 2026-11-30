package aigwadmin

import (
	"strings"
	"testing"
)

func TestKeyCommands(t *testing.T) {
	cases := []struct {
		name    string
		run     func() (KeyCommand, error)
		want    string
		wantErr string
	}{
		{
			"setup", func() (KeyCommand, error) { return SetupCommand("gemini", "", "", false) },
			"observer aigateway setup --provider gemini --key-stdin", "",
		},
		{"setup with id and url", func() (KeyCommand, error) {
			return SetupCommand("openai-compatible", "vllm", "http://127.0.0.1:8000", false)
		}, "observer aigateway setup --provider openai-compatible --id vllm --base-url http://127.0.0.1:8000 --key-stdin", ""},
		{
			"setup per developer", func() (KeyCommand, error) { return SetupCommand("openai", "", "", true) },
			"observer aigateway setup --provider openai --per-developer", "",
		},
		{"setup unknown", func() (KeyCommand, error) { return SetupCommand("x", "", "", false) }, "", "unknown provider"},
		{"setup needs url", func() (KeyCommand, error) { return SetupCommand("azure-openai", "", "", false) }, "", "needs a base URL"},
		{"setup injection url", func() (KeyCommand, error) {
			return SetupCommand("openai-compatible", "", "https://a.example/$(rm)", false)
		}, "", "safely"},
		{
			"add", func() (KeyCommand, error) { return AddCommand("vllm", "local", "https://llm.example", false) },
			"observer aigateway upstreams add --id vllm --kind local --base-url https://llm.example --key-stdin", "",
		},
		{"add bad id", func() (KeyCommand, error) { return AddCommand("A B", "local", "https://llm.example", false) }, "", "upstream id"},
		{
			"mint default", func() (KeyCommand, error) { return MintCommand("", "", "", "") },
			"observer aigateway keys mint --out ./superbased-gateway.key", "",
		},
		{
			"mint label quoted", func() (KeyCommand, error) { return MintCommand("u1", "chatbot", "my app", "/tmp/k") },
			"observer aigateway keys mint --user u1 --service chatbot --label 'my app' --out /tmp/k", "",
		},
		{"mint label injection", func() (KeyCommand, error) { return MintCommand("", "", "x'; rm -rf ~", "") }, "", "safely"},
		{"mint path newline", func() (KeyCommand, error) { return MintCommand("", "", "", "a\nb") }, "", "line break"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kc, err := tc.run()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || kc.Command != tc.want || kc.ActionRequired != "run_in_terminal" || kc.Why == "" {
				t.Fatalf("got %+v err %v, want %q", kc, err, tc.want)
			}
		})
	}
}
