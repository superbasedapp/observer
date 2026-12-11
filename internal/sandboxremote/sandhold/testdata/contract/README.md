# SandHold customer contract (client copy)

`customer/` is a byte-identical copy of SandHold's `contract/customer/` at the
commit named in `VERSION` (`rahulraj80/SandHold`, Apache-2.0; the repository's
own copy of SandHold's contract files, with LICENSE and NOTICE, is
`third_party/sandhold/`). SandHold owns these files (its note 41 D2): its
handlers write them, and every client built elsewhere tests against them.

- `VERSION` names the SandHold commit the copy was taken at and the date.
- `MANIFEST.sha256` lists every file with its SHA-256 (`sha256sum` format,
  paths relative to this directory).
- `../../contract_test.go` and its siblings replay the files the client depends
  on (sign-in, whoami, targets, the sandbox lifecycle, the timeout, exec,
  files, the terminal and its pipe mode, key revoke and the refusals) against
  `internal/sandboxremote/sandhold`.
- `TestContractManifest` checks the manifest against the files, and
  `TestContractCopyIsSandHolds` checks the copy against
  `third_party/sandhold/contract/customer` (or a SandHold checkout named by
  `SANDHOLD_REPO`).

Rule (SandHold `contract/README.md`): adding a field is compatible; renaming,
removing or rewording one needs the clients ready first.

Refresh: copy `third_party/sandhold/` from the new SandHold commit, copy its
`contract/customer/*.json` here, then run

    sha256sum customer/*.json > MANIFEST.sha256

update `VERSION`, and make the tests pass.
