package guestidentity

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
)

func TestNewIndependentIdentities(t *testing.T) {
	names, ids, macs := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for range 1000 {
		identity, err := New()
		if err != nil {
			t.Fatal(err)
		}
		if err := identity.Validate(); err != nil {
			t.Fatal(err)
		}
		for _, prefix := range []string{"cage-", "claude-", "lima-", "agent-vm-"} {
			if strings.HasPrefix(strings.ToLower(identity.Hostname), prefix) {
				t.Fatal("project prefix in guest hostname")
			}
		}
		if len(identity.Hostname) > 15 || names[identity.Hostname] || ids[identity.UUID] {
			t.Fatal("duplicate or invalid machine identity")
		}
		names[identity.Hostname], ids[identity.UUID] = true, true
		for _, value := range []string{identity.MACAddress, identity.GatewayMACAddress} {
			address, err := net.ParseMAC(value)
			if err != nil || len(address) != 6 || address[0]&3 != 2 || macs[value] {
				t.Fatal("duplicate or invalid MAC")
			}
			macs[value] = true
		}
		if len(identity.MachineID()) != 32 {
			t.Fatal("invalid systemd machine ID")
		}
		if len(identity.SystemSerial) != 12 || len(identity.BoardSerial) != 12 || len(identity.ChassisSerial) != 12 {
			t.Fatal("missing hardware serials")
		}
		data, err := json.Marshal(identity)
		if err != nil {
			t.Fatal(err)
		}
		var restored Identity
		if err := json.Unmarshal(data, &restored); err != nil || restored != *identity {
			t.Fatal("identity did not round trip")
		}
	}
}

func TestRandomnessFailureAndMACCollision(t *testing.T) {
	// Check every truncation of a deterministic valid generation, including
	// failures after the hostname has already consumed its random bytes.
	random := bytes.NewReader(make([]byte, 256))
	identity, err := generate(random)
	consumed := 256 - random.Len()
	for size := range consumed {
		if _, err := generate(bytes.NewReader(make([]byte, size))); !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("accepted short random input of %d bytes: %v", size, err)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := identity.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidateRejectsUnsafeIdentity(t *testing.T) {
	identity, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Identity){
		func(i *Identity) { i.Hostname = "bad;command" },
		func(i *Identity) { i.Hostname = strings.Repeat("a", 16) },
		func(i *Identity) { i.UUID = "not-a-uuid" },
		func(i *Identity) { i.MACAddress = "01:00:00:00:00:00" },
		func(i *Identity) { i.MACAddress = "00:00:00:00:00:00" },
		func(i *Identity) { i.GatewayMACAddress = i.MACAddress },
		func(i *Identity) { i.SystemSerial = "BAD,COMMA" },
		func(i *Identity) { i.BoardSerial = "SHORT" },
		func(i *Identity) { i.ChassisSerial = "lower1234567" },
		func(i *Identity) { i.SystemManufacturer = "Bad,Vendor" },
		func(i *Identity) { i.SystemProduct = "Bad=Model" },
		func(i *Identity) { i.BoardManufacturer = "Line\nBreak" },
		func(i *Identity) { i.BoardProduct = " LeadingSpace" },
		func(i *Identity) { i.ChassisManufacturer = "TrailingSpace " },
		func(i *Identity) { i.SystemProduct = "NonASCII\u00e9" },
		func(i *Identity) { i.BoardProduct = strings.Repeat("A", 129) },
	} {
		broken := *identity
		mutate(&broken)
		if broken.Validate() == nil {
			t.Fatal("accepted invalid identity")
		}
	}
	var absent *Identity
	if absent.Validate() == nil {
		t.Fatal("accepted nil identity")
	}
}

func TestLegacyIdentityWithoutSMBIOSVendorRemainsValid(t *testing.T) {
	legacy := Identity{
		Hostname:          "DESKTOP-A1B2C3D",
		UUID:              "12345678-1234-4123-8123-123456789abc",
		MACAddress:        "02:11:22:33:44:55",
		GatewayMACAddress: "02:11:22:33:44:56",
		SystemSerial:      "A1B2C3D4E5F6",
		BoardSerial:       "G7H8J9K0L1M2",
		ChassisSerial:     "N3P4Q5R6S7T8",
	}
	if err := legacy.Validate(); err != nil {
		t.Fatalf("rejected legacy DESKTOP identity without SMBIOS vendor fields: %v", err)
	}
	laptop := legacy
	laptop.Hostname = "LAPTOP-A1B2C3D"
	if err := laptop.Validate(); err != nil {
		t.Fatalf("rejected legacy LAPTOP identity without SMBIOS vendor fields: %v", err)
	}
	// Identity must remain comparable with Go ==.
	copied := legacy
	if copied != legacy {
		t.Fatal("Identity equality failed")
	}
}

func TestApplyHostnameSyncsCatalogSMBIOS(t *testing.T) {
	id, err := NewForOS("linux")
	if err != nil {
		t.Fatal(err)
	}
	id.ApplyHostname("op7010-a1b2c3")
	if id.Hostname != "op7010-a1b2c3" {
		t.Fatalf("Hostname = %q, want op7010-a1b2c3", id.Hostname)
	}
	if id.SystemManufacturer != "Dell" || !strings.HasPrefix(id.SystemProduct, "OptiPlex 7010") ||
		id.BoardManufacturer != "Dell" || id.BoardProduct != id.SystemProduct || id.ChassisManufacturer != "Dell" {
		t.Fatalf("SMBIOS did not sync to OptiPlex 7010: %+v", id)
	}
	prevMfg, prevProd := id.SystemManufacturer, id.SystemProduct
	id.ApplyHostname("MY-CUSTOM-PC")
	if id.Hostname != "MY-CUSTOM-PC" || id.SystemManufacturer != prevMfg || id.SystemProduct != prevProd {
		t.Fatalf("custom hostname unexpectedly cleared SMBIOS: %+v", id)
	}
}
