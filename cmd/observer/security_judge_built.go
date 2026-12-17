//go:build !sbo_omit_security && !sbo_omit_judge_client

package main

// judgeClientBuilt: the judge client (component judge.client) is part of
// this build, so sorting findings with a model can run (security_triage.go
// says "not part of this build" otherwise).
const judgeClientBuilt = true
