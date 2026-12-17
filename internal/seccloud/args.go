package seccloud

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Tested Prowler versions: the OCSF reader was checked against 5.55.0, and
// the argument table and OCSF layout hold across the 5 series.
const (
	TestedVersion = "5.55.0"
	minMajor      = 5
	maxMajor      = 5
)

// BetaNote is the one sentence that marks the cloud check as beta wherever it
// is offered (the dashboard card, the CLI help): what it was really tested
// against. Beta changes the label, never the rules (registration, read-only
// access, consent, not checked never shown as clean).
const BetaNote = "Beta: tested against a local AWS stand-in and recorded Prowler " + TestedVersion + " output, and Observer's own Hetzner Cloud, Scaleway and OVHcloud checks against local stand-ins of their APIs; not yet against a live account of any of the seven clouds."

// VersionArgs asks Prowler its version.
var VersionArgs = []string{"--version"}

// ParseVersion reads Prowler's --version answer ("Prowler 5.55.0"). ok is
// false when the answer is not a version or the major version was not
// tested.
func ParseVersion(out string) (version string, ok bool) {
	for _, f := range strings.Fields(out) {
		f = strings.TrimPrefix(f, "v")
		parts := strings.Split(f, ".")
		if len(parts) < 2 {
			continue
		}
		major, err := strconv.Atoi(parts[0])
		if err != nil {
			continue
		}
		if _, err := strconv.Atoi(parts[1]); err != nil {
			continue
		}
		return f, major >= minMajor && major <= maxMajor
	}
	return "", false
}

// excludedChecks are the checks a scan never runs: each downloads code,
// user data, logs or settings values to look for secrets in them (Prowler
// 5.55.0's detect-secrets checks), which is more than reading a setting.
var excludedChecks = map[Provider][]string{
	AWS: {
		"amplify_app_no_secrets_in_environment",
		"apigateway_restapi_no_secrets_in_stage_variables",
		"autoscaling_find_secrets_ec2_launch_configuration",
		"awslambda_function_no_secrets_in_code",
		"awslambda_function_no_secrets_in_variables",
		"awslambda_layer_no_secrets_in_content",
		"batch_job_definition_no_secrets",
		"cloudformation_stack_outputs_find_secrets",
		"cloudwatch_log_group_no_secrets_in_logs",
		"codebuild_project_no_secrets_in_variables",
		"codecommit_repository_no_secrets",
		"datapipeline_pipeline_no_secrets_in_definition",
		"ec2_instance_secrets_user_data",
		"ec2_launch_template_no_secrets",
		"ecr_repository_image_no_secrets",
		"ecs_task_definitions_no_environment_secrets",
		"elasticbeanstalk_environment_no_secrets_in_configuration",
		"glue_catalog_connection_no_secrets",
		"glue_etl_jobs_no_secrets_in_arguments",
		"sagemaker_notebook_instance_no_secrets",
		"ssm_document_secrets",
		"stepfunctions_statemachine_no_secrets_in_definition",
	},
}

// ExcludedChecks returns the checks a scan of p never runs.
func ExcludedChecks(p Provider) []string { return append([]string(nil), excludedChecks[p]...) }

// forbidden are Prowler options a scan never passes: fixing, uploading,
// notifying, assuming other roles, loading outside code or settings, and
// validating discovered secrets against the provider.
var forbidden = map[string]bool{
	"--fixer": true, "--fixer-config": true, "--list-fixer": true, "--list-fixers": true, "--list-remediations": true,
	"--scan-secrets-validate": true,
	"--security-hub":          true, "--send-sh-only-fails": true, "--skip-sh-update": true,
	"--push-to-cloud": true, "--shodan": true, "--slack": true,
	"--output-bucket": true, "--output-bucket-no-assume": true,
	"--role": true, "--organizations-role": true, "--external-id": true, "--mfa": true, "--impersonate-service-account": true,
	"--checks-folder": true, "-x": true, "--config-file": true, "--mutelist-file": true, "-w": true,
	"--custom-checks-metadata-file": true, "--credentials-file": true, "--sp-env-auth": true, "--browser-auth": true,
}

// allowed are the only options a scan passes, with how many values each
// takes (-1: one or more).
var allowed = map[string]int{
	"--profile": 1, "--az-cli-auth": 0, "--subscription-ids": 1, "--project-ids": 1,
	"--output-formats": 1, "--output-directory": 1, "--output-filename": 1,
	"--no-banner": 0, "--no-color": 0, "--ignore-exit-code-3": 0, "--log-level": 1,
	"--excluded-check": -1, "--service": -1, "--list-checks-json": 0,
}

// ScanPlan names a run's output.
type ScanPlan struct {
	OutputDir  string
	OutputName string
	// Services limits the run to these Prowler services (empty: every
	// service).
	Services []string
	// Exclude are more checks the run leaves out: the checks of Prowler's
	// own list that belong to the secret-reading family (SecretFamily), so
	// a newer 5.x check of that kind never runs.
	Exclude []string
}

// OutputFile is the results file Prowler writes for a plan.
func (p ScanPlan) OutputFile(join func(...string) string) string {
	return join(p.OutputDir, p.OutputName+".ocsf.json")
}

// Args is Prowler's argument list for a scan of a: the provider, the
// account's login, OCSF output, exit code 3 (checks failed) not an error,
// and the excluded checks.
func Args(a Account, plan ScanPlan) ([]string, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	info, _ := Info(a.Provider)
	if info.Engine != EngineProwler {
		return nil, ErrNotProwler
	}
	args := []string{string(a.Provider)}
	args = append(args, info.authArgs(a)...)
	args = append(args, "--output-formats", "json-ocsf", "--output-directory", plan.OutputDir, "--output-filename", plan.OutputName,
		"--no-banner", "--no-color", "--ignore-exit-code-3", "--log-level", "ERROR")
	svc, err := services(plan.Services)
	if err != nil {
		return nil, err
	}
	args = append(args, svc...)
	ex, err := excluded(a.Provider, plan.Exclude)
	if err != nil {
		return nil, err
	}
	if len(ex) > 0 {
		args = append(args, "--excluded-check")
		args = append(args, ex...)
	}
	return args, CheckArgs(args)
}

// checkName is the shape of a Prowler check name.
var checkName = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,127}$`)

// secretFamily are the name parts of Prowler's checks that download code,
// user data, logs or settings values to look for secrets in them. Secrets
// Manager and Key Vault checks (secretsmanager_..., keyvault_..._secret_...)
// read settings only and do not match.
var secretFamily = []string{"no_secrets", "find_secrets", "_secrets_in_", "instance_secrets", "document_secrets"}

// SecretFamily reports whether a check belongs to the secret-reading
// family a scan never runs.
func SecretFamily(check string) bool {
	for _, part := range secretFamily {
		if strings.Contains(check, part) {
			return true
		}
	}
	return false
}

// excluded is the fixed list for p and the plan's own, each once, sorted.
func excluded(p Provider, more []string) ([]string, error) {
	seen := map[string]bool{}
	for _, c := range excludedChecks[p] {
		seen[c] = true
	}
	for _, c := range more {
		if !checkName.MatchString(c) {
			return nil, fmt.Errorf("%w: %q is not a check name", ErrForbiddenArg, c)
		}
		seen[c] = true
	}
	out := make([]string, 0, len(seen))
	for c := range seen {
		out = append(out, c)
	}
	sort.Strings(out)
	return out, nil
}

// ListArgs is Prowler's argument list that names the checks a scan of a
// would run (no network: Prowler lists its own checks).
func ListArgs(a Account, plan ScanPlan) ([]string, error) {
	info, ok := Info(a.Provider)
	if !ok {
		return nil, ErrUnknownProvider
	}
	if info.Engine != EngineProwler {
		return nil, ErrNotProwler
	}
	args := []string{string(a.Provider), "--list-checks-json", "--no-banner", "--no-color"}
	svc, err := services(plan.Services)
	if err != nil {
		return nil, err
	}
	args = append(args, svc...)
	return args, CheckArgs(args)
}

func services(names []string) ([]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	out := []string{"--service"}
	for _, s := range names {
		if !serviceNameRe.MatchString(s) {
			return nil, fmt.Errorf("%q: %w", s, ErrService)
		}
		out = append(out, s)
	}
	return out, nil
}

// CheckArgs refuses an argument list that is not a provider followed only
// by the allowed options, or that holds an option Observer never passes. A
// value may not start with "-" (it would read as an option).
func CheckArgs(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: empty", ErrForbiddenArg)
	}
	if info, ok := Info(Provider(args[0])); !ok || info.Engine != EngineProwler {
		return fmt.Errorf("%w: %q is not a cloud Prowler reads", ErrForbiddenArg, args[0])
	}
	for i := 1; i < len(args); i++ {
		a := args[i]
		name, _, _ := strings.Cut(a, "=")
		if forbidden[name] {
			return fmt.Errorf("%w: %s", ErrForbiddenArg, name)
		}
		n, ok := allowed[a]
		if !ok {
			return fmt.Errorf("%w: %q", ErrForbiddenArg, a)
		}
		switch {
		case n > 0:
			for j := 0; j < n; j++ {
				i++
				if i >= len(args) || args[i] == "" || strings.HasPrefix(args[i], "-") {
					return fmt.Errorf("%w: %s needs a value", ErrForbiddenArg, a)
				}
			}
		case n < 0:
			k := 0
			for i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
				k++
			}
			if k == 0 {
				return fmt.Errorf("%w: %s needs a value", ErrForbiddenArg, a)
			}
		}
	}
	return nil
}

// EnvInherit are the variables a scan copies from the person's
// environment: the home directory and locale, and where the Google Cloud
// login lives. Every AWS_, AZURE_ and GOOGLE_ name is refused by the shared
// runner, so Prowler reads the person's own logins from their default
// places under HOME (~/.aws, ~/.azure, ~/.config/gcloud); a login kept
// elsewhere through one of those variables is not reached.
func EnvInherit(p Provider) []string {
	base := []string{"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL"}
	if p == GCP {
		return append(base, "CLOUDSDK_CONFIG")
	}
	return base
}

// EnvSet are the literal variables a scan sets: the account's local
// endpoint (an AWS stand-in on this machine), and nothing else.
func EnvSet(a Account) []string {
	if a.Endpoint != "" && a.Validate() == nil {
		return []string{"AWS_ENDPOINT_URL=" + a.Endpoint}
	}
	return nil
}
