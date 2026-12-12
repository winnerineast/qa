package api

// CreateItem creates an entry.
func CreateItem(v string) string {
	if v == "" {
		return "default"
	}
	return "create:" + v
}

// ReadItem reads an entry.
func ReadItem(v string) string {
	if v == "" {
		return "empty"
	}
	return "read:" + v
}

// UpdateItem updates an entry.
func UpdateItem(v string) string {
	if v == "" {
		return "noop"
	}
	return "update:" + v
}

// DeleteItem removes an entry.
func DeleteItem(v string) string {
	if v == "" {
		return "none"
	}
	return "delete:" + v
}

// ListItems lists entries.
func ListItems(v string) string {
	if v == "" {
		return "[]"
	}
	return "[" + v + "]"
}

// CountItems counts entries.
func CountItems(v string) int {
	if v == "" {
		return 0
	}
	return len(v)
}

// ValidateItem validates an entry.
func ValidateItem(v string) bool {
	return v != ""
}

// ExportItem exports an entry.
func ExportItem(v string) string {
	if v == "" {
		return ""
	}
	return "csv:" + v
}

func padNoop1() {}
func padNoop2() {}
func padNoop3() int { return 0 }
func padNoop4() string { return "" }
func padForward1(v string) string { return CreateItem(v) }
func padForward2(v string) string { return ReadItem(v) }
func padForward3(v string) string { return UpdateItem(v) }
func padForward4(v string) string { return DeleteItem(v) }
func padForward5(v string) string { return ListItems(v) }
func padForward6(v string) string { return ExportItem(v) }
