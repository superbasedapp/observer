package secengine

// nuclei.go is the pin of the app scanner the box assessment's phase 3 uses
// (W2): nuclei, run INSIDE the run box against the app started there, with its
// update check and its out-of-band server switched off. The package stays pure:
// this file holds only the pin and the closed flag list. The pinned release zip
// reaches this machine on a person's action only: the box dialog's Install or
// `observer security assess box install-nuclei` downloads it through sandbox
// setup's egress lane (sandbox.setup.net), or the command takes a zip the person
// downloaded (--zip). Either way the zip is checked against the size and digest
// below before the one program is unpacked, and the box assessment uploads that
// program and checks its digest again in the box.

// The nuclei release Observer is pinned to.
const (
	// NucleiEngine names the engine.
	NucleiEngine = "nuclei"
	// NucleiVersion is the pinned release.
	NucleiVersion = "3.11.1"
	// NucleiAsset is the linux amd64 release zip.
	NucleiAsset = "nuclei_3.11.1_linux_amd64.zip"
	// NucleiZipSHA256 is the zip's sha256 as the release page publishes it (the
	// release API's digest of the asset). The release's own checksums file was not
	// cross-checked when the pin was written: see the wiki page of the box
	// assessment build.
	NucleiZipSHA256 = "ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6"
	// NucleiZipBytes is the zip's exact size.
	NucleiZipBytes int64 = 46148343
	// NucleiProgram is the one file of the zip Observer keeps.
	NucleiProgram = "nuclei"
	// NucleiMaxProgramBytes bounds the unpacked program.
	NucleiMaxProgramBytes int64 = 400 << 20
	nucleiReleaseBase           = "https://github.com/projectdiscovery/nuclei/releases/download/v"
)

// NucleiURL is where the pinned zip is published: shown to the person, and the
// URL the guided download fetches on their action.
func NucleiURL() string { return nucleiReleaseBase + NucleiVersion + "/" + NucleiAsset }

// NucleiFlags is the closed set of flags every box run passes beside the target,
// the template directory and the output file: no out-of-band server (-ni), no
// update or template download (-duc), machine-readable output, a modest rate, one
// try and a short timeout per request.
func NucleiFlags() []string {
	return []string{"-ni", "-duc", "-silent", "-jsonl", "-nc", "-rl", "20", "-c", "5", "-timeout", "5", "-retries", "0"}
}
