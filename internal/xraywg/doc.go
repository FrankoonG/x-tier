// Package xraywg is X-Tier's lifecycle-owned WireGuard inbound adapter.
//
// The server/bind integration is adapted from Xray-core commit 1bdb488c9ec0,
// proxy/wireguard/{server,bind,wireguard}.go (Mozilla Public License 2.0).
// LICENSE retains the upstream license. The bounded userspace TUN integration
// derives from the same commit's proxy/wireguard/gvisortun/tun.go and retains
// its WireGuard LLC MIT notice and LICENSE.MIT. No upstream registry is replaced.
package xraywg
