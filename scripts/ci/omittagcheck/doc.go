// Package omittagcheck holds the hermetic test of scripts/omit-tag-check.sh's
// vet narrowing (differing_pkgs): each case copies the script into a
// throwaway git repository holding a small fixture module and runs it there,
// so the test never vets the real tree. It has no non-test code.
package omittagcheck
