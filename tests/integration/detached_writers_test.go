package integration

import "testing"

func TestDetachedWritersConcurrentWithMainRefContention(t *testing.T) {
	RunDetachedWritersConcurrentWithMainRefContentionTest(t)
}

func TestDetachedWritersTraceProvesNoGlobalLockOverMainRef(t *testing.T) {
	RunDetachedWritersTraceProvesNoGlobalLockOverMainRefTest(t)
}

func TestDetachedWritersReplayAndFaultIsolationUnderContention(t *testing.T) {
	RunDetachedWritersReplayAndFaultIsolationUnderContentionTest(t)
}
