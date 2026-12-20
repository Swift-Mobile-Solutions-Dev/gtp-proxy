package main

import (
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/gtpu"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/metrics"
)

// gtpuCounters snapshots the relay counters for the Prometheus collector.
func gtpuCounters(s *gtpu.Stats) metrics.GTPUCounters {
	return metrics.GTPUCounters{
		RxPackets: s.RxPackets.Load(), RxBytes: s.RxBytes.Load(),
		TxPackets: s.TxPackets.Load(), TxBytes: s.TxBytes.Load(),
		Drops: map[string]uint64{
			"malformed":        s.DropMalformed.Load(),
			"unsupported_type": s.DropUnsupported.Load(),
			"unknown_teid":     s.DropUnknownTEID.Load(),
			"spoofed_source":   s.DropSrcMismatch.Load(),
			"tx_error":         s.DropTxError.Load(),
			"rate_limited":     s.DropRateLimited.Load(),
			"mtu_exceeded":     s.DropMTU.Load(),
		},
	}
}
