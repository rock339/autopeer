package bird_test

import (
	"testing"

	"dn42-autopeer/internal/render/bird"
)

func BenchmarkRenderPeer(b *testing.B) {
	peer := dualPeerFixture()
	node := nodeFixture()
	meta := metaFixture()

	b.ResetTimer()
	for range b.N {
		if _, err := bird.RenderPeer(peer, node, meta, bird.Options{}); err != nil {
			b.Fatal(err)
		}
	}
}
