// SPDX-License-Identifier: Apache-2.0
package keep

import _ "embed"

//go:embed schema.sql
var schemaSQL string

// FetchUpstream works around the Windows HTTP proxy limit because the upstream gateway rejects chunked requests: https://github.com/org/repo/issues/42
func FetchUpstream() string {
	return schemaSQL
}
