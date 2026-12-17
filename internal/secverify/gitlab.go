package secverify

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
	"text/template"
)

// GitLabParams are the values the GitLab CI template pins (lane S2b). As
// for the GitHub workflow, every field is validated against a closed
// character set before it is written into YAML.
type GitLabParams struct {
	// Version, ArchiveSHA256, VendorKey and ReleaseBaseURL pin the observer
	// release exactly as WorkflowParams does.
	Version, ArchiveSHA256, VendorKey, ReleaseBaseURL string
	// PolicyProject is the full path of the protected GitLab project
	// ("group/subgroup/project") holding the policy file and the keys file.
	PolicyProject string
	// PolicyRef is the full commit SHA of that project the policy is read
	// at.
	PolicyRef string
	// PolicyPath and KeysPath are the policy file's and the keys file's
	// paths inside that project.
	PolicyPath, KeysPath string
	// Image is the container image the jobs run in: it needs a POSIX shell,
	// git, curl, openssl 3, sha256sum, tar and (for the empty network
	// namespace) unshare. Pin it by digest.
	Image string
}

// DefaultGitLabImage is the image the template names when none is given:
// Debian bookworm with git and curl (openssl comes with ca-certificates,
// unshare and setpriv with util-linux). The template's comment says to pin
// it by digest.
const DefaultGitLabImage = "buildpack-deps:bookworm-scm"

// ExampleGitLabParams are the placeholder values the documented example is
// rendered from: the digest and the policy ref are all zeros, so the
// example fails closed until real values are filled in.
func ExampleGitLabParams(vendorKey string) GitLabParams {
	return GitLabParams{
		Version:        "v0.0.0",
		ArchiveSHA256:  strings.Repeat("0", 64),
		VendorKey:      vendorKey,
		ReleaseBaseURL: DefaultReleaseBaseURL,
		PolicyProject:  "your-group/observer-security-policy",
		PolicyRef:      strings.Repeat("0", 40),
		PolicyPath:     DefaultPolicyPath,
		KeysPath:       DefaultKeysPath,
		Image:          DefaultGitLabImage,
	}
}

var (
	// gitlabProjectRE is a GitLab project's full path: a group, any
	// subgroups and the project, each a GitLab path segment.
	gitlabProjectRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}(/[A-Za-z0-9][A-Za-z0-9._-]{0,63}){1,9}$`)
	// imageRE is a container image reference with no character YAML or the
	// shell would read: registry, path, tag and digest.
	imageRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,200}(:[0-9]{1,5}/[a-z0-9._/-]{1,200})?(:[A-Za-z0-9._-]{1,128})?(@sha256:[0-9a-f]{64})?$`)
)

// Validate checks every value against its closed shape.
func (p GitLabParams) Validate() error {
	check := func(name, v string, re *regexp.Regexp) error {
		if !re.MatchString(v) {
			return fmt.Errorf("%w: %s %q", ErrWorkflowParams, name, clipSafe(v, 80))
		}
		return nil
	}
	if err := check("version", p.Version, tagRE); err != nil {
		return err
	}
	if err := check("archive sha256 (64 lowercase hex)", p.ArchiveSHA256, sha256RE); err != nil {
		return err
	}
	if k, err := base64.StdEncoding.DecodeString(p.VendorKey); p.VendorKey == "" || err != nil || len(k) != 32 {
		return fmt.Errorf("%w: vendor key is not a base64 Ed25519 public key", ErrWorkflowParams)
	}
	if err := check("release base URL (https, no trailing slash)", strings.TrimSuffix(p.ReleaseBaseURL, "/"), httpsRE); err != nil {
		return err
	}
	if err := check("policy project (group/project)", p.PolicyProject, gitlabProjectRE); err != nil {
		return err
	}
	if strings.Contains(p.PolicyProject, "..") || strings.HasSuffix(p.PolicyProject, ".git") {
		return fmt.Errorf("%w: policy project %q", ErrWorkflowParams, clipSafe(p.PolicyProject, 80))
	}
	if err := check("policy ref (full commit SHA)", p.PolicyRef, commitRE); err != nil {
		return err
	}
	for _, f := range []struct{ name, v string }{{"policy path", p.PolicyPath}, {"keys path", p.KeysPath}} {
		if err := check(f.name, f.v, relPathRE); err != nil {
			return err
		}
		if ValidRelPath(f.v) != nil {
			return fmt.Errorf("%w: %s %q", ErrWorkflowParams, f.name, clipSafe(f.v, 80))
		}
	}
	return check("image (a container image reference)", p.Image, imageRE)
}

// The GitLab release step: the same pinned archive, digest and vendor
// signature checks as the GitHub workflow, into a directory outside the
// project's work tree.
const gitlabRelease = `{{define "glrelease"}}      # The pinned observer release: digest, then vendor Ed25519 signature.
      obs="$work/observer"
      mkdir -p "$obs"
      ( cd "$obs"
        curl -fsSL --proto '=https' --tlsv1.2 -o "$VERIFY_ARCHIVE" "$VERIFY_RELEASES/$VERIFY_VERSION/$VERIFY_ARCHIVE"
        curl -fsSL --proto '=https' --tlsv1.2 -o "$VERIFY_ARCHIVE.sig" "$VERIFY_RELEASES/$VERIFY_VERSION/$VERIFY_ARCHIVE.sig"
        echo "$VERIFY_SHA256  $VERIFY_ARCHIVE" | sha256sum -c --strict -
        test "$(stat -c %s "$VERIFY_ARCHIVE.sig")" = 64
        printf '%s\n' '-----BEGIN PUBLIC KEY-----' "MCowBQYDK2VwAyEA$VERIFY_VENDOR_KEY" '-----END PUBLIC KEY-----' > vendor.pem
        openssl pkeyutl -verify -pubin -inkey vendor.pem -rawin -in "$VERIFY_ARCHIVE" -sigfile "$VERIFY_ARCHIVE.sig"
        tar -xzf "$VERIFY_ARCHIVE" observer
        ./observer --version )
{{end}}`

var gitlabTmpl = template.Must(template.Must(template.New("gitlab").Funcs(template.FuncMap{"upper": strings.ToUpper}).Parse(gitlabRelease)).Parse(`# observer security verify for GitLab merge requests. Generated by
# ` + "`observer security verify template --gitlab`" + `; docs/security-verify.md "GitLab"
# explains the setup.
#
# WHEN THIS CHECK BINDS. GitLab blocks a merge on a failed job only where the
# project requires passing pipelines (Settings > Merge requests > Pipelines
# must succeed, every tier). Against the merge request's own author it binds
# only when the author cannot edit the job:
#   - Ultimate: run it from a pipeline execution policy, whose jobs the
#     project's own configuration cannot remove or skip; or
#   - every tier: point the project's CI/CD configuration file at a file in
#     the protected project {{.PolicyProject}} (Settings > CI/CD > General
#     pipelines, for example .gitlab-ci.yml@{{.PolicyProject}})
#     that carries these jobs and runs the project's own .gitlab-ci.yml as a
#     child pipeline (trigger with strategy: depend), and keep write access
#     to that project, and the Maintainer role that can change the setting,
#     to the people who may change the check. Do not include the project's
#     file into this one: GitLab deep-merges an included job of the same
#     name into these jobs, so keys these jobs do not set would survive.
# Copied into the project's own .gitlab-ci.yml it is ADVISORY ONLY: a merge
# request can rewrite it. A merge request from a fork runs its pipeline in
# the fork with the fork's configuration, so the check does not bind there.
#
# What it does: the engines job downloads Opengrep and Trivy from their
# vendors and checks them against the pins below. The verify job reads the
# merge request's change as data (it never runs anything from it), fetches the
# observer release pinned below by version, SHA-256 and vendor Ed25519
# signature, reads the policy from the protected project at a pinned commit
# (with the job token: add this project to that project's job token
# allowlist), and runs ` + "`observer security verify`" + `. Its exit code is the
# verdict: 0 pass, 1 fail, 2 unknown. The report job publishes the reports:
# the Code Quality report, shown in the merge request on every tier, and the
# SARIF report, shown on Ultimate. It always succeeds, because GitLab reads a
# SARIF report only from a job that succeeded; it never changes the verdict.
#
# Isolation: verify runs in an empty network namespace when the runner allows
# it (root with CAP_SYS_ADMIN, as on a privileged runner, or passwordless
# sudo on a shell runner). Otherwise Opengrep runs alone and Trivy reads
# "not run: no isolation"; a policy that lists trivy in require makes that
# unknown instead.
#
# The image should be pinned by digest (image@sha256:...).

observer-security-engines:
  stage: test
  image: {{.Image}}
  # Nothing from an included file's default: (before_script runs in the
  # job's own shell) or global variables: reaches this job.
  inherit:
    default: false
    variables: false
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  variables:
    GIT_STRATEGY: none
  script:
    - |
      set -e
      PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
      export PATH
      # The pins are shell assignments, not CI/CD variables: a project or
      # pipeline variable of the same name cannot override them.
{{- range .Engines}}
      VERIFY_{{upper .Name}}_URL='{{.URL}}'
      VERIFY_{{upper .Name}}_SHA256='{{.SHA256}}'
{{- if .Member}}
      VERIFY_{{upper .Name}}_BINARY_SHA256='{{.BinarySHA256}}'
{{- end}}
{{- end}}
      rm -rf downloads observer-scan-engines
      mkdir -p downloads observer-scan-engines
{{- range .Engines}}
      curl -fsSL --proto '=https' --tlsv1.2 -o "downloads/{{.Asset}}" "$VERIFY_{{upper .Name}}_URL"
      echo "$VERIFY_{{upper .Name}}_SHA256  downloads/{{.Asset}}" | sha256sum -c --strict -
{{- if .Member}}
      tar -xzf "downloads/{{.Asset}}" -C observer-scan-engines {{.Member}}
      echo "$VERIFY_{{upper .Name}}_BINARY_SHA256  observer-scan-engines/{{.Member}}" | sha256sum -c --strict -
{{- else}}
      mv "downloads/{{.Asset}}" observer-scan-engines/{{.Name}}
{{- end}}
{{- end}}
  artifacts:
    paths:
      - observer-scan-engines/
    expire_in: 1 day

observer-security-verify:
  stage: test
  image: {{.Image}}
  # Nothing from an included file's default: (before_script runs in the
  # job's own shell) or global variables: reaches this job.
  inherit:
    default: false
    variables: false
  needs:
    - job: observer-security-engines
      artifacts: true
  rules:
    # Runs even when the engines job failed: the engines then read not
    # checked, never a skipped (passing) check.
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
      when: always
  variables:
    GIT_DEPTH: "0"
    GIT_SUBMODULE_STRATEGY: none
    GIT_LFS_SKIP_SMUDGE: "1"
  # The verdict is this job's exit code: a failure is never allowed.
  allow_failure: false
  script:
    - |
      set -e
      PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
      export PATH
      # The pins are shell assignments, not CI/CD variables: a project or
      # pipeline variable of the same name cannot override them.
      VERIFY_RELEASES='{{.ReleaseBaseURL}}'
      VERIFY_VERSION='{{.Version}}'
      VERIFY_ARCHIVE='{{.Archive}}'
      VERIFY_SHA256='{{.ArchiveSHA256}}'
      VERIFY_VENDOR_KEY='{{.VendorKey}}'
      VERIFY_POLICY_PROJECT='{{.PolicyProject}}'
      VERIFY_POLICY_REF='{{.PolicyRef}}'
      work="$(mktemp -d)"
      # The change: the merge request's head (its source branch, also in a
      # merged results or merge train pipeline) against its target branch.
      base="${CI_MERGE_REQUEST_TARGET_BRANCH_SHA:-$CI_MERGE_REQUEST_DIFF_BASE_SHA}"
      head="${CI_MERGE_REQUEST_SOURCE_BRANCH_SHA:-$CI_COMMIT_SHA}"
      git fetch --no-tags --quiet origin "+refs/heads/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME:refs/remotes/origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
      if git fetch --no-tags --quiet origin '+refs/notes/observer:refs/notes/observer'; then
        echo "change record notes fetched"
      else
        echo "no refs/notes/observer on this project: every commit reads unknown_provenance"
      fi

      # The protected policy at its pinned commit, read with the job token.
      auth="$(printf 'gitlab-ci-token:%s' "$CI_JOB_TOKEN" | base64 | tr -d '\n')"
      git init --quiet "$work/policy"
      git -C "$work/policy" -c "http.extraHeader=Authorization: Basic $auth" fetch --no-tags --quiet \
        "$CI_SERVER_URL/$VERIFY_POLICY_PROJECT.git" "$VERIFY_POLICY_REF" ||
        git -C "$work/policy" -c "http.extraHeader=Authorization: Basic $auth" fetch --no-tags --quiet \
          "$CI_SERVER_URL/$VERIFY_POLICY_PROJECT.git" '+refs/heads/*:refs/remotes/policy/*'
      git -C "$work/policy" -c advice.detachedHead=false checkout --quiet --detach "$VERIFY_POLICY_REF"
      test "$(git -C "$work/policy" rev-parse HEAD)" = "$VERIFY_POLICY_REF"
      keys=""
      if [ -f "$work/policy/{{.KeysPath}}" ]; then
        keys="$work/policy/{{.KeysPath}}"
      fi

{{template "glrelease" .}}
      # The scan engines from the engines job, moved out of the work tree.
      # They keep their pin digests; verify hashes them again.
      mkdir -p "$work/engines"
      if [ -d observer-scan-engines ]; then
        for f in observer-scan-engines/*; do
          if [ -f "$f" ]; then mv "$f" "$work/engines/" && chmod 0755 "$work/engines/${f##*/}"; fi
        done
        rm -rf observer-scan-engines
      fi

      # An empty network namespace when the runner allows one: nothing verify
      # starts, engine or git, can reach the network.
      set --
      if [ "$(id -u)" = 0 ]; then
        if unshare --net -- true 2>/dev/null; then set -- unshare --net --; fi
      elif sudo -n unshare --net -- true 2>/dev/null; then
        set -- sudo -n -E unshare --net -- setpriv --reuid="$(id -u)" --regid="$(id -g)" --clear-groups --
      fi
      if [ "$#" = 0 ]; then
        echo "this runner cannot start verify in an empty network namespace: Opengrep runs alone and Trivy reads not run: no isolation"
      fi
      "$@" "$obs/observer" security verify \
        --repo . \
        --base "$base" \
        --head "$head" \
        --policy "$work/policy/{{.PolicyPath}}" \
        ${keys:+--keys "$keys"} \
        --driver-dir "$work/engines" \
        --sarif observer-security.sarif \
        --codequality gl-code-quality-report.json
  artifacts:
    when: always
    paths:
      - observer-security.sarif
      - gl-code-quality-report.json
    expire_in: 7 days

observer-security-report:
  stage: test
  image: {{.Image}}
  # Nothing from an included file's default: (before_script runs in the
  # job's own shell) or global variables: reaches this job.
  inherit:
    default: false
    variables: false
  needs:
    - job: observer-security-verify
      artifacts: true
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
      when: always
  variables:
    GIT_STRATEGY: none
  script:
    - |
      set -e
      if [ ! -s gl-code-quality-report.json ]; then
        # verify wrote no report: say so, never an empty (clean) one.
        printf '%s\n' '[{"description":"observer security verify wrote no report: the verdict is unknown (see the verify job)","check_name":"observer/verdict","fingerprint":"observer-security-verify-no-report","severity":"blocker","location":{"path":".gitlab-ci.yml","lines":{"begin":1}}}]' > gl-code-quality-report.json
      fi
      echo "the verdict is the observer-security-verify job's exit code; this job only publishes the reports"
  artifacts:
    when: always
    reports:
      codequality: gl-code-quality-report.json
      sarif: observer-security.sarif
    expire_in: 7 days
`))

// RenderGitLabCI renders the GitLab CI template with p's values.
func RenderGitLabCI(p GitLabParams) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	engines, err := workflowEngines()
	if err != nil {
		return "", err
	}
	data := struct {
		GitLabParams
		Archive string
		Engines []workflowEngine
	}{p, "observer-" + p.Version + "-linux-x64.tar.gz", engines}
	data.ReleaseBaseURL = strings.TrimSuffix(p.ReleaseBaseURL, "/")
	var b strings.Builder
	if err := gitlabTmpl.Execute(&b, data); err != nil {
		return "", fmt.Errorf("secverify.RenderGitLabCI: %w", err)
	}
	return b.String(), nil
}
