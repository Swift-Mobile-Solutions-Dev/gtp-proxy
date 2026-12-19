package session

import "math/rand/v2"

// TEID layout: the low shardBits bits carry the owning shard index, so a TEID
// alone selects its shard without any global lookup. The remaining idBits are
// a per-shard bijective permutation of a counter, which makes allocation
// collision-free by construction (for 2^idBits allocations) while avoiding
// trivially sequential values.
const (
	shardBits = 6
	// NumShards is the fixed number of table shards.
	NumShards = 1 << shardBits
	shardMask = NumShards - 1
	idBits    = 32 - shardBits
	idMask    = 1<<idBits - 1

	maxAllocTries = 1024
)

type teidGen struct {
	ctr, mul, off uint32
}

func newTEIDGen() teidGen {
	return teidGen{mul: rand.Uint32() | 1, off: rand.Uint32()}
}

// next returns the next candidate TEID for the given shard. The caller must
// still check for liveness conflicts (and the invalid TEID 0).
func (g *teidGen) next(shard uint32) uint32 {
	g.ctr++
	id := (g.ctr*g.mul + g.off) & idMask
	return id<<shardBits | shard
}

// shardOf returns the shard index encoded in a TEID.
func shardOf(teid uint32) uint32 { return teid & shardMask }

// hashIMSI is FNV-1a over the IMSI digits.
func hashIMSI(s string) uint32 {
	h := uint32(2166136261)
	for i := 0; i < len(s); i++ {
		h = (h ^ uint32(s[i])) * 16777619
	}
	return h
}
