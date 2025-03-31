package classfier

import (
	"strings"
)

var (
	trashErrors = []string{
		"lost connection to test machine",
		"loop exited with status 11",
		"no output from test machine",
	}
)

func contains(s *[]string, e string) bool {
	for _, v := range *s {
		if strings.Contains(e, v) {
			return true
		}
	}
	return false
}

func IsTrashError(error string) bool {
	return contains(&trashErrors, error)
}

func IsTargetError(targetErrors *[]string, error string, parsedError string) bool {
	if (parsedError != "") {
		return contains(targetErrors, parsedError) || contains(targetErrors, error)
	}
	return contains(targetErrors, error)
}
