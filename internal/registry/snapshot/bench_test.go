package snapshot

import (
	"fmt"
	"testing"
	"time"
)

func BenchmarkBuild(b *testing.B) {
	const objects = 10000

	blobs := make([]Blob, 0, objects)
	for index := 0; index < objects; index++ {
		if index%4 == 0 {
			blobs = append(blobs, Blob{
				Path: fmt.Sprintf("data/aut-num/AS%d", 4242420000+index),
				Data: []byte(fmt.Sprintf("aut-num: AS%d\nas-name: AS-%d\nmnt-by: MNT-%d\nsource: DN42\n", 4242420000+index, index, index)),
			})
			continue
		}
		address := fmt.Sprintf("172.%d.%d.0/24", 16+(index%16), index%256)
		blobs = append(blobs, Blob{
			Path: fmt.Sprintf("data/route/%d", index),
			Data: []byte(fmt.Sprintf("route: %s\norigin: AS%d\nsource: DN42\n", address, 4242420000+index)),
		})
	}

	parsedAt := time.Unix(0, 0)
	b.ResetTimer()

	for range b.N {
		if _, err := Build("benchmark", blobs, parsedAt); err != nil {
			b.Fatal(err)
		}
	}
}
