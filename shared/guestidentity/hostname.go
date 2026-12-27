// SPDX-License-Identifier: Apache-2.0

package guestidentity

import (
	"crypto/rand"
	_ "embed"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
)

// Only public model names and derived aliases are embedded. Environment creation
// never downloads a catalog or reads hardware identifiers from the host.
//
//go:embed hardware.csv
var hardwareCSV string

type hardwareProfile struct {
	kind, vendor, model, prefix string
}

type hardwareCatalog struct {
	computers, motherboards []hardwareProfile
	desktops, laptops       []hardwareProfile
	byPrefix                map[string][]hardwareProfile
}

var loadHardwareCatalog = sync.OnceValues(func() (*hardwareCatalog, error) {
	return parseHardwareCatalog(strings.NewReader(hardwareCSV))
})

var hardwarePrefixPattern = regexp.MustCompile(`^[A-Z][A-Z0-9]{1,6}$`)

func parseHardwareCatalog(input io.Reader) (*hardwareCatalog, error) {
	reader := csv.NewReader(input)
	reader.FieldsPerRecord = 4
	header, err := reader.Read()
	if err != nil || !slices.Equal(header, []string{"kind", "vendor", "model", "prefix"}) {
		return nil, errors.New("invalid hardware catalog header")
	}
	catalog := &hardwareCatalog{byPrefix: make(map[string][]hardwareProfile)}
	seen := make(map[string]bool)
	for {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errors.New("invalid hardware catalog row")
		}
		profile := hardwareProfile{row[0], row[1], row[2], row[3]}
		if !hardwarePrefixPattern.MatchString(profile.prefix) || !validSMBIOSText(profile.model) || !validSMBIOSText(profile.vendor) || strings.ContainsFunc(profile.model, unicode.IsControl) {
			return nil, errors.New("invalid hardware model or hostname prefix")
		}
		switch profile.vendor {
		case "Dell", "HP", "Lenovo", "ASRock":
		default:
			return nil, errors.New("unknown hardware catalog vendor")
		}
		key := strings.Join(row[:3], "\x00")
		if seen[key] {
			return nil, errors.New("duplicate hardware catalog model")
		}
		seen[key] = true
		switch profile.kind {
		case "desktop", "workstation":
			catalog.computers = append(catalog.computers, profile)
			catalog.desktops = append(catalog.desktops, profile)
		case "laptop":
			catalog.computers = append(catalog.computers, profile)
			catalog.laptops = append(catalog.laptops, profile)
		case "motherboard":
			catalog.motherboards = append(catalog.motherboards, profile)
		default:
			return nil, errors.New("unknown hardware catalog kind")
		}
		catalog.byPrefix[profile.prefix] = append(catalog.byPrefix[profile.prefix], profile)
	}
	if len(catalog.computers) == 0 || len(catalog.motherboards) == 0 {
		return nil, errors.New("hardware catalog is missing a required model group")
	}
	return catalog, nil
}

func randomIndex(random io.Reader, length int) (int, error) {
	if length < 1 {
		return 0, errors.New("empty hostname choice")
	}
	index, err := rand.Int(random, big.NewInt(int64(length)))
	if err != nil {
		return 0, err
	}
	return int(index.Int64()), nil
}

func randomHostnameSuffix(random io.Reader, length int) (string, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	result := make([]byte, 0, length)
	for len(result) < length {
		var value [1]byte
		if _, err := io.ReadFull(random, value[:]); err != nil {
			return "", err
		}
		// 252 is divisible by 36: reject the remaining byte values to avoid bias.
		if value[0] < 252 {
			result = append(result, alphabet[int(value[0])%len(alphabet)])
		}
	}
	return string(result), nil
}

func generateHostname(random io.Reader) (string, error) {
	hostname, _, err := generateHostnameForOS(random, "")
	return hostname, err
}

func generateHostnameForOS(random io.Reader, guestOS string) (string, hardwareProfile, error) {
	catalog, err := loadHardwareCatalog()
	if err != nil {
		return "", hardwareProfile{}, err
	}
	if strings.EqualFold(strings.TrimSpace(guestOS), "linux") {
		slot, err := randomIndex(random, 3)
		if err != nil {
			return "", hardwareProfile{}, err
		}
		profiles := catalog.computers
		if slot == 2 {
			profiles = catalog.motherboards
		}
		index, err := randomIndex(random, len(profiles))
		if err != nil {
			return "", hardwareProfile{}, err
		}
		extra, err := randomIndex(random, 2)
		if err != nil {
			return "", hardwareProfile{}, err
		}
		suffix, err := randomHostnameSuffix(random, 6+extra)
		if err != nil {
			return "", hardwareProfile{}, err
		}
		profile := profiles[index]
		hostname := strings.ToLower(profile.prefix + "-" + suffix)
		if !hostnamePattern.MatchString(hostname) {
			return "", hardwareProfile{}, fmt.Errorf("generated hostname exceeds portable naming rules")
		}
		return hostname, profile, nil
	}
	// Five equally likely styles, not a claim about hardware/OS market share:
	// Windows desktop/laptop, two OEM-model slots, and a motherboard-model slot.
	style, err := randomIndex(random, 5)
	if err != nil {
		return "", hardwareProfile{}, err
	}
	if style < 2 {
		prefix := []string{"DESKTOP", "LAPTOP"}[style]
		suffix, err := randomHostnameSuffix(random, 7)
		if err != nil {
			return "", hardwareProfile{}, err
		}
		pool := catalog.desktops
		if style == 1 {
			pool = catalog.laptops
		}
		if len(pool) == 0 {
			pool = catalog.computers
		}
		index, err := randomIndex(random, len(pool))
		if err != nil {
			return "", hardwareProfile{}, err
		}
		return prefix + "-" + suffix, pool[index], nil
	}
	profiles := catalog.computers
	if style == 4 {
		profiles = catalog.motherboards
	}
	index, err := randomIndex(random, len(profiles))
	if err != nil {
		return "", hardwareProfile{}, err
	}
	extra, err := randomIndex(random, 2)
	if err != nil {
		return "", hardwareProfile{}, err
	}
	suffix, err := randomHostnameSuffix(random, 6+extra)
	if err != nil {
		return "", hardwareProfile{}, err
	}
	profile := profiles[index]
	hostname := profile.prefix + "-" + suffix
	lower, err := randomIndex(random, 2)
	if err != nil {
		return "", hardwareProfile{}, err
	}
	if lower == 1 {
		hostname = strings.ToLower(hostname)
	}
	if !hostnamePattern.MatchString(hostname) {
		return "", hardwareProfile{}, fmt.Errorf("generated hostname exceeds portable naming rules")
	}
	return hostname, profile, nil
}
