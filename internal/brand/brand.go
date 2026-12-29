// Package brand holds the product's display name. Changing it here changes the
// browser page, the reports and the live page; the command and the Go module
// stay "dnsrel".
package brand

import _ "embed"

const (
	Name   = "DalilDNS"
	NameAR = "دليل DNS"
	// Version is raised by hand with each release, together with CHANGELOG.md.
	Version = "1.0.0"
)

// PageCSS is the look of the downloadable HTML report and the live monitoring
// page: the same colours as the browser page (internal/gui/style.css).
//
//go:embed page.css
var PageCSS string
