// SPDX-License-Identifier: Apache-2.0
package qemu

import (
	"slices"
	"testing"

	"github.com/Lee-xeo/Claude-Cage/shared/guestidentity"
)

func TestGuestIdentityArgs(t *testing.T) {
	if got := guestIdentityArgs(nil); got != nil {
		t.Fatalf("nil identity produced %v", got)
	}
	legacy := &guestidentity.Identity{UUID: "12345678-1234-4123-8123-123456789abc"}
	wantLegacy := []string{"-uuid", legacy.UUID}
	if got := guestIdentityArgs(legacy); !slices.Equal(got, wantLegacy) {
		t.Fatalf("legacy identity args = %v, want %v", got, wantLegacy)
	}
	full := &guestidentity.Identity{
		UUID:          "12345678-1234-4123-8123-123456789abc",
		SystemSerial:  "A1B2C3D4E5F6",
		BoardSerial:   "G7H8J9K0L1M2",
		ChassisSerial: "N3P4Q5R6S7T8",
	}
	wantFull := []string{
		"-uuid", full.UUID,
		"-smbios", "type=1,uuid=" + full.UUID + ",serial=" + full.SystemSerial,
		"-smbios", "type=2,serial=" + full.BoardSerial,
		"-smbios", "type=3,serial=" + full.ChassisSerial,
	}
	if got := guestIdentityArgs(full); !slices.Equal(got, wantFull) {
		t.Fatalf("full identity args = %v, want %v", got, wantFull)
	}
	withHardware := &guestidentity.Identity{
		UUID:                "12345678-1234-4123-8123-123456789abc",
		SystemSerial:        "A1B2C3D4E5F6",
		BoardSerial:         "G7H8J9K0L1M2",
		ChassisSerial:       "N3P4Q5R6S7T8",
		SystemManufacturer:  "Lenovo",
		SystemProduct:       "ThinkPad T14 Gen 4",
		BoardManufacturer:   "Lenovo",
		BoardProduct:        "ThinkPad T14 Gen 4",
		ChassisManufacturer: "Lenovo",
	}
	wantWithHardware := []string{
		"-uuid", withHardware.UUID,
		"-smbios", "type=1,uuid=" + withHardware.UUID + ",manufacturer=Lenovo,product=ThinkPad T14 Gen 4,serial=" + withHardware.SystemSerial,
		"-smbios", "type=2,manufacturer=Lenovo,product=ThinkPad T14 Gen 4,serial=" + withHardware.BoardSerial,
		"-smbios", "type=3,manufacturer=Lenovo,serial=" + withHardware.ChassisSerial,
	}
	if got := guestIdentityArgs(withHardware); !slices.Equal(got, wantWithHardware) {
		t.Fatalf("hardware identity args = %v, want %v", got, wantWithHardware)
	}
	vendorOnly := &guestidentity.Identity{
		UUID:                "12345678-1234-4123-8123-123456789abc",
		SystemManufacturer:  "Dell",
		SystemProduct:       "OptiPlex 7010",
		BoardManufacturer:   "Dell",
		BoardProduct:        "OptiPlex 7010",
		ChassisManufacturer: "Dell",
	}
	wantVendorOnly := []string{
		"-uuid", vendorOnly.UUID,
		"-smbios", "type=1,uuid=" + vendorOnly.UUID + ",manufacturer=Dell,product=OptiPlex 7010",
		"-smbios", "type=2,manufacturer=Dell,product=OptiPlex 7010",
		"-smbios", "type=3,manufacturer=Dell",
	}
	if got := guestIdentityArgs(vendorOnly); !slices.Equal(got, wantVendorOnly) {
		t.Fatalf("vendor-only identity args = %v, want %v", got, wantVendorOnly)
	}
}
