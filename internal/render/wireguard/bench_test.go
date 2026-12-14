package wireguard_test

import (
	"testing"

	"dn42-autopeer/internal/render/wireguard"
)

func BenchmarkRenderPeer(b *testing.B) {
	peer := peerFixture()
	node := nodeFixture()
	meta := metaFixture()

	b.ResetTimer()
	for range b.N {
		if _, err := wireguard.RenderPeer(peer, node, meta); err != nil {
			b.Fatal(err)
		}
	}
}
