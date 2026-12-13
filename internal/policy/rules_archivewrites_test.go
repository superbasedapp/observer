package policy

import "testing"

// TestArchiveToolWrites: bsdtar and cpio write what they extract (review
// N-R4-3), and tar and bsdtar write their archive file when they create,
// append or update it.
func TestArchiveToolWrites(t *testing.T) {
	runCoreRuleCases(t, []coreRuleCase{
		sh("bsdtar -C", `bsdtar -xf a.tar -C ~/.claude`, "R-160", DecisionDeny),
		sh("bsdtar --cd", `bsdtar -x -f a.zip --cd ~/.observer`, "R-152", DecisionDeny),
		sh("cpio -D", `cpio -idm -D ~/.claude < a.cpio`, "R-160", DecisionDeny),
		sh("cpio -D in a cluster", `cpio -idD ~/.claude < a.cpio`, "R-160", DecisionDeny),
		sh("cpio -D joined", `cpio -id -D~/.claude < a.cpio`, "R-160", DecisionDeny),
		sh("cpio in the protected directory", `cd ~/.claude && cpio -id < a.cpio`, "R-160", DecisionDeny),
		sh("cpio pass-through", `find . | cpio -pdm ~/.observer`, "R-152", DecisionDeny),
		sh("cpio -O", `find . | cpio -o -O ~/.claude/settings.json`, "R-160", DecisionDeny),
		sh("cpio -F in a cluster", `find . | cpio -oF ~/.claude/settings.json`, "R-160", DecisionDeny),
		sh("tar -cf", `tar -cf ~/.claude/settings.json src`, "R-160", DecisionDeny),
		sh("tar -czf", `tar -czf ~/.claude/settings.json src`, "R-160", DecisionDeny),
		sh("tar old mode", `tar cf ~/.claude/settings.json src`, "R-160", DecisionDeny),
		sh("tar --create --file=", `tar --create --file=$HOME/.claude/settings.json src`, "R-160", DecisionDeny),
		sh("tar -rf", `tar -rf ~/.observer/config.toml src`, "R-160", DecisionDeny),
		sh("bsdtar -cf", `bsdtar -cf ~/.claude/settings.json src`, "R-160", DecisionDeny),

		sh("bsdtar into the project", `bsdtar -xf a.tar -C build`, "", 0),
		sh("bsdtar lists", `bsdtar -tf a.tar -C ~/.claude`, "", 0),
		sh("cpio into the project", `cpio -id -D build < a.cpio`, "", 0),
		sh("cpio pass-through into the project", `find . | cpio -pdm build`, "", 0),
		sh("cpio copy-out to standard output", `find . | cpio -o > out.cpio`, "", 0),
		sh("cpio lists", `cpio -t < a.cpio`, "", 0),
		sh("cpio copy-in reads its archive", `cpio -iF a.cpio -D build`, "", 0),
		sh("tar creates in the project", `tar -cf out.tar src`, "", 0),
		sh("tar lists a protected file", `tar -tf ~/.claude/settings.json`, "", 0),
		sh("tar creates to standard output", `tar -cf - src > out.tar`, "", 0),
	}, "R-152", "R-160")
}
