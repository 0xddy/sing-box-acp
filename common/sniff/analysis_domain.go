package sniff

import (
	"slices"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

const extensionEncryptedClientHello = 0xfe0d

// Keep the visible SNI for analysis even when the router prefers a DNS hint.
// The ECH extension also occurs in GREASE and does not confirm ECH use.
func observeClientHello(metadata *adapter.InboundContext, name string, extensions []uint16) {
	metadata.SniffDomain = name
	metadata.SniffECHPresent = slices.Contains(extensions, extensionEncryptedClientHello)
	if domain := M.ParseSocksaddrHostPort(name, 0).Fqdn; domain != "" && (domain != metadata.ECHPublicName || !metadata.SniffECHPresent) {
		metadata.Domain = domain
	}
}
