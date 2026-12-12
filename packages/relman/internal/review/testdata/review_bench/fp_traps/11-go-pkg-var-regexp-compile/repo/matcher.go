package sample

import "regexp"

var (
	firstRe = regexp.MustCompile(`^[a-z]+$`)
)

// MatchFirst reports whether s matches firstRe.
func MatchFirst(s string) bool {
	return firstRe.MatchString(s)
}

var (
	secondRe = regexp.MustCompile(`^[0-9]+$`)
)

// MatchSecond reports whether s matches secondRe.
func MatchSecond(s string) bool {
	return secondRe.MatchString(s)
}
