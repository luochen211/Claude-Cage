// SPDX-License-Identifier: Apache-2.0

// Package guestidentity creates public, per-environment machine identifiers.
// These identifiers are not credentials and must never be used for authentication.
package guestidentity

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
)

type Identity struct {
	Hostname            string `json:"hostname" yaml:"hostname"`
	UUID                string `json:"uuid" yaml:"uuid"`
	MACAddress          string `json:"macAddress" yaml:"macAddress"`
	GatewayMACAddress   string `json:"gatewayMacAddress" yaml:"gatewayMacAddress"`
	SystemSerial        string `json:"systemSerial,omitempty" yaml:"systemSerial,omitempty"`
	BoardSerial         string `json:"boardSerial,omitempty" yaml:"boardSerial,omitempty"`
	ChassisSerial       string `json:"chassisSerial,omitempty" yaml:"chassisSerial,omitempty"`
	SystemManufacturer  string `json:"systemManufacturer,omitempty" yaml:"systemManufacturer,omitempty"`
	SystemProduct       string `json:"systemProduct,omitempty" yaml:"systemProduct,omitempty"`
	BoardManufacturer   string `json:"boardManufacturer,omitempty" yaml:"boardManufacturer,omitempty"`
	BoardProduct        string `json:"boardProduct,omitempty" yaml:"boardProduct,omitempty"`
	ChassisManufacturer string `json:"chassisManufacturer,omitempty" yaml:"chassisManufacturer,omitempty"`
}

// New uses independent random bytes for the hostname, UUID, MACs and hardware serials.
// Persist its result at creation; reconnecting must reuse the saved identity.
func New() (*Identity, error) { return generateForOS(rand.Reader, "") }

// NewForOS generates a fresh guest identity tailored to guestOS (for example
// "linux" omits Windows DESKTOP-/LAPTOP- prefixes and uses lowercase hardware
// hostnames paired with matching SMBIOS vendor/product strings).
func NewForOS(guestOS string) (*Identity, error) { return generateForOS(rand.Reader, guestOS) }

func generate(random io.Reader) (*Identity, error) { return generateForOS(random, "") }

func generateForOS(random io.Reader, guestOS string) (*Identity, error) {
	hostname, profile, err := generateHostnameForOS(random, guestOS)
	if err != nil {
		return nil, fmt.Errorf("generate guest hostname: %w", err)
	}
	var b [28]byte
	if _, err := io.ReadFull(random, b[:]); err != nil {
		return nil, err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	mac := func(raw []byte) string {
		raw[0] = raw[0]&0xfc | 0x02 // locally administered, unicast
		return net.HardwareAddr(raw).String()
	}
	guest, gateway := mac(b[16:22]), mac(b[22:28])
	if guest == gateway {
		b[27] ^= 1
		gateway = mac(b[22:28])
	}
	systemSerial, err := randomHostnameSuffix(random, 12)
	if err != nil {
		return nil, err
	}
	boardSerial, err := randomHostnameSuffix(random, 12)
	if err != nil {
		return nil, err
	}
	chassisSerial, err := randomHostnameSuffix(random, 12)
	if err != nil {
		return nil, err
	}
	identity := &Identity{
		Hostname:   hostname,
		UUID:       fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:16]),
		MACAddress: guest, GatewayMACAddress: gateway,
		SystemSerial: systemSerial, BoardSerial: boardSerial, ChassisSerial: chassisSerial,
	}
	applyHardwareProfile(identity, profile)
	return identity, nil
}

func applyHardwareProfile(identity *Identity, profile hardwareProfile) {
	if identity == nil || !validSMBIOSText(profile.vendor) || !validSMBIOSText(profile.model) {
		return
	}
	identity.SystemManufacturer = profile.vendor
	identity.SystemProduct = profile.model
	identity.BoardManufacturer = profile.vendor
	identity.BoardProduct = profile.model
	identity.ChassisManufacturer = profile.vendor
}

// ApplyHostname sets i.Hostname and, when hostname uses a catalog hardware
// prefix (such as "op7010-a1b2c3"), aligns the SMBIOS vendor/product fields
// with a matching entry from the embedded hardware catalog.
func (i *Identity) ApplyHostname(hostname string) {
	if i == nil {
		return
	}
	i.Hostname = hostname
	parts := strings.Split(hostname, "-")
	if len(parts) != 2 {
		return
	}
	catalog, err := loadHardwareCatalog()
	if err != nil {
		return
	}
	candidates := catalog.byPrefix[strings.ToUpper(parts[0])]
	if len(candidates) == 0 {
		return
	}
	for _, candidate := range candidates {
		if i.SystemManufacturer == candidate.vendor && i.SystemProduct == candidate.model {
			return
		}
	}
	idx, err := randomIndex(rand.Reader, len(candidates))
	if err != nil {
		idx = 0
	}
	applyHardwareProfile(i, candidates[idx])
}

var hostnamePattern = regexp.MustCompile(`^[A-Za-z](?:[A-Za-z0-9-]{0,13}[A-Za-z0-9])?$`)
var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
var serialPattern = regexp.MustCompile(`^[A-Z0-9]{8,24}$`)

// validSMBIOSText accepts printable ASCII strings that are safe to embed in
// comma-delimited QEMU -smbios key=value options (no commas, equals signs,
// control characters, or leading/trailing whitespace).
func validSMBIOSText(s string) bool {
	if len(s) == 0 || len(s) > 128 || strings.TrimSpace(s) != s {
		return false
	}
	for idx := 0; idx < len(s); idx++ {
		c := s[idx]
		if c < 0x20 || c > 0x7e || c == ',' || c == '=' {
			return false
		}
	}
	return true
}

func (i *Identity) Validate() error {
	if i == nil || !hostnamePattern.MatchString(i.Hostname) || !uuidPattern.MatchString(i.UUID) {
		return errors.New("invalid guest hostname or UUID")
	}
	for _, text := range []string{i.MACAddress, i.GatewayMACAddress} {
		mac, err := net.ParseMAC(text)
		if err != nil || len(mac) != 6 || mac.String() != text || mac[0]&3 != 2 {
			return errors.New("guest MAC must be a canonical locally administered unicast address")
		}
	}
	if i.MACAddress == i.GatewayMACAddress {
		return errors.New("guest and gateway MAC must differ")
	}
	for _, serial := range []string{i.SystemSerial, i.BoardSerial, i.ChassisSerial} {
		if serial != "" && !serialPattern.MatchString(serial) {
			return errors.New("invalid guest hardware serial")
		}
	}
	for _, field := range []string{
		i.SystemManufacturer,
		i.SystemProduct,
		i.BoardManufacturer,
		i.BoardProduct,
		i.ChassisManufacturer,
	} {
		if field != "" && !validSMBIOSText(field) {
			return errors.New("invalid guest SMBIOS hardware field")
		}
	}
	return nil
}

// MachineID is the systemd/D-Bus representation of the environment UUID.
func (i *Identity) MachineID() string { return strings.ReplaceAll(i.UUID, "-", "") }
