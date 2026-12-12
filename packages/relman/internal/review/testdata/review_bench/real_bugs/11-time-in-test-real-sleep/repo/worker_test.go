package worker

import (
	"testing"
	"time"
)

func TestAsyncFlakySleep(t *testing.T) {
	time.Sleep(100 * time.Millisecond)
}
