// Package mercusyssms provides a Go client for sending and managing SMS
// messages through compatible Mercusys 5G/LTE routers.
//
// The package communicates with the router's local web-management API and
// reproduces the encrypted session protocol used by the router's own web UI.
// The package supports the Mercusys MB520-5G V1 (5G AX3000) and MB115-4G V1
// protocols. Select the router explicitly with Config.Model for new clients;
// an empty Model retains the historical MB520-5G default.
//
// The router API is undocumented and may change between firmware versions.
// Applications should therefore treat firmware upgrades as compatibility
// events and test them before deployment.
package mercusyssms
