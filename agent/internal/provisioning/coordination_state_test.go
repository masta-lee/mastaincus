package provisioning

import (
	"context"
	"testing"
)

func TestRepeatedLegacyCoordinationPreservesReadOnlyChecks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e := New()
	e.activeMaintenanceCancel = cancel
	for range 3 {
		e.SetMaintenanceCoordination(false)
		e.SetCompatPermit(nil)
		if ctx.Err() != nil {
			t.Fatal("unchanged authenticated legacy heartbeat cancelled read-only readiness")
		}
	}
	if e.maintenanceCoordinated || e.compatPermit != nil {
		t.Fatal("legacy heartbeat granted maintenance authority")
	}
}

func TestCoordinationWithdrawalAndAuthenticationFailureStillCancel(t *testing.T) {
	for _, failure := range []string{"withdrawal", "authentication"} {
		t.Run(failure, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			e := New()
			e.activeMaintenanceCancel = cancel
			e.compatPermit = &CompatPermit{RequestID: maintenanceTestRequest}
			e.worldPermit = &LegacyWorldPermit{Node: maintenanceTestNode}
			if failure == "withdrawal" {
				e.maintenanceCoordinated = true
				e.SetMaintenanceCoordination(false)
			} else {
				e.InvalidateMaintenancePermits()
			}
			if ctx.Err() != context.Canceled || e.compatPermit != nil || e.maintenanceCoordinated {
				t.Fatal("lost authority did not cancel the original active work")
			}
			if failure == "authentication" && (e.worldPermit != nil || e.permitGeneration != 1) {
				t.Fatal("authentication failure retained a permit or generation")
			}
		})
	}
}
