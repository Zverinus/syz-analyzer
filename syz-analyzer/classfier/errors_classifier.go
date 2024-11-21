package classfier

var (
	trashErrors = []string {
		"lost connection to test machine",
		"loop exited with status 11",
		"no output from test machine",
	}
)

func contains[T comparable](s []T, e T) bool {
	for _, v := range s {
		if v == e {
			return true
		}
	}
	return false
}

func IsTrashError(error string) bool {
	return contains(trashErrors, error)
}