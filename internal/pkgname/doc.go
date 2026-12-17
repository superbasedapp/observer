// Package pkgname is the one owner of a package name's comparable form:
// the name as its registry treats it, so two spellings of one package
// (Jinja2 and jinja2 on PyPI, Newtonsoft.Json and newtonsoft.json on
// NuGet) compare and key as one. A finding, a lockfile lookup and an
// advisory match all go through Canon.
//
// It is pure: no database, HTTP, fsnotify, exec or file I/O (pinned by
// imports_test.go). The display name stays what the project wrote; only
// keys and comparisons use Canon.
package pkgname
