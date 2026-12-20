package config

import (
	"sort"
	"strings"
)

// Candidates lists every route that applies to imsi and apn, least to most
// specific. The last element is what Lookup returns. It allocates and is meant
// for the dry-run simulator, not the packet path.
func (m *Matcher) Candidates(imsi, apn string) []Match {
	apn = strings.ToLower(apn)
	var out []Match
	for i := len(m.lens) - 1; i >= 0; i-- { // lens is descending
		l := m.lens[i]
		if l > len(imsi) {
			continue
		}
		es := m.byPrefix[imsi[:l]]
		type scored struct{ score, idx int }
		var cs []scored
		for j := range es {
			if s := apnScore(es[j].apn, apn); s > 0 {
				cs = append(cs, scored{s, j})
			}
		}
		// Ascending score; among equal scores the earliest route wins, so it
		// must come last.
		sort.Slice(cs, func(a, b int) bool {
			if cs[a].score != cs[b].score {
				return cs[a].score < cs[b].score
			}
			return cs[a].idx > cs[b].idx
		})
		for _, c := range cs {
			out = append(out, es[c.idx].match)
		}
	}
	return out
}
