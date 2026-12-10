//go:build !linux

package provisioning

import (
	"context"
	"fmt"
)

func loadMaintenanceCheckSchedule() (maintenanceCheckSchedule, error) {
	return maintenanceCheckSchedule{}, fmt.Errorf("Linux host required")
}
func saveMaintenanceCheckSchedule(maintenanceCheckSchedule) error {
	return fmt.Errorf("Linux host required")
}
func advanceServiceSecurity(context.Context, *maintenanceCheckSchedule, []Guest, *CompatPermit, string) error {
	return fmt.Errorf("Linux host required")
}
func readProvisioningResourceVisibility(context.Context) error {
	return fmt.Errorf("Linux host required")
}
func ensureCoordinatedDiskSupport(context.Context) error    { return fmt.Errorf("Linux host required") }
func readOnlyProvisioningDiskSupport(context.Context) error { return fmt.Errorf("Linux host required") }
func readAgentMaintenanceSafety(context.Context) error      { return fmt.Errorf("Linux host required") }
func readMaintenanceWriteDeferral(context.Context) error    { return fmt.Errorf("Linux host required") }
func resumeAgentServiceIncusMaintenance(context.Context, *agentServiceIntent, *CompatPermit) error {
	return fmt.Errorf("Linux host required")
}
