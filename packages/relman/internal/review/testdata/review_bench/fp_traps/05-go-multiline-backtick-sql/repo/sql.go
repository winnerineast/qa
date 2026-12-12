package sqltrap

// BuildQuery returns a formatted multi-line SQL statement.
func BuildQuery() string {
	return `
                        SELECT id, name
                        -- // not a comment inside backtick
                        # not a hash comment either
                        FROM items
	`
}
