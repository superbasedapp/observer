package config

// EditFile applies edit to the config file at path (the global config when
// path is empty) and writes only what changed: the one keyed config writer
// for a command that sets a few keys. It holds the config write lock the
// dashboard's save pipeline holds, loads the file, runs edit on a copy,
// validates the result, and patches only the keys that differ
// (StructuralPatches + PatchFile, which keeps the file's comments and its
// previous bytes as the backup). A file that holds three keys still holds
// three keys plus the edited one afterwards; nothing else is written out.
// An edit that changes nothing writes nothing. It returns the config as
// written.
//
// The copy edit receives is shallow: an edit that changes a map or slice
// must replace it rather than mutate it in place, or the diff cannot see
// the change (EditAppLanes clones its maps for that reason).
func EditFile(path string, edit func(c *Config) error) (Config, error) {
	resolved, err := ResolveGlobalPath(path)
	if err != nil {
		return Config{}, err
	}
	mu := WriteLock()
	mu.Lock()
	defer mu.Unlock()
	cfg, err := Load(LoadOptions{GlobalPath: resolved})
	if err != nil {
		return Config{}, err
	}
	next := cfg
	if err := edit(&next); err != nil {
		return Config{}, err
	}
	if err := Validate(next); err != nil {
		return Config{}, err
	}
	patches, err := StructuralPatches(cfg, next)
	if err != nil {
		return Config{}, err
	}
	if len(patches) == 0 {
		return next, nil
	}
	if _, err := PatchFile(resolved, next, patches); err != nil {
		return Config{}, err
	}
	return next, nil
}
