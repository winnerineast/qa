package worker

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestWorkerWithSynctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(100 * time.Millisecond)
	})
	time.Sleep(0)
}

func BenchmarkWorkerTiming(b *testing.B) {
	start := time.Now()
	_ = time.Since(start)
}
