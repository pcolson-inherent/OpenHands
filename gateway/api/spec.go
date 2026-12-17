// Package api embeds the versioned OpenAPI contract of the gateway.
package api

import _ "embed"

// OpenAPI is the OpenAPI 3.1 document, in JSON form, describing the gateway.
//
//go:embed openapi.json
var OpenAPI []byte
