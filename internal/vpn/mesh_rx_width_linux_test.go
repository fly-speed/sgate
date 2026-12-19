package vpn

import (
	ip4 "golang.org/x/net/ipv4"
	"testing"
)

type meshWidthReader struct{ n, slots int }

func (r *meshWidthReader) ReadBatch(ms []ip4.Message, flags int) (int, error) {
	r.slots = len(ms)
	return min(len(ms), r.n), nil
}
func TestMeshReadWidth(t *testing.T) {
	r := new(meshWidthReader)
	s := meshBatchSocket{reader: r}
	var ms [32]ip4.Message
	for i, v := range [][2]int{{1, 4}, {4, 4}, {1, 8}, {1, 8}, {4, 4}, {8, 8}, {24, 32}, {4, 32}, {3, 32}, {1, 8}, {1, 8}, {1, 4}} {
		r.n = v[0]
		if n, e := s.ReadBatch(ms[:], 0); e != nil || n != r.n || r.slots != v[1] {
			t.Fatal(i, n, e, r.slots)
		}
	}
}
