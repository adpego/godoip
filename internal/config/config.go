package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"

	"gopkg.in/yaml.v3"
)

type ServerConfig struct {
	TCPPort                 int    `yaml:"tcp_port"`
	UDPPort                 int    `yaml:"udp_port"`
	DoIPVersion             uint8  `yaml:"doip_version"`
	LogicalAddress          int    `yaml:"logical_address"`    // DoIP entity address, also the ECU physical address
	FunctionalAddress       int    `yaml:"functional_address"` // UDS functional address; defaults to 0xE400
	VIN                     string `yaml:"vin"`                // announced VIN; defaults to DID 0xF190 if present
	EID                     string `yaml:"eid"`                // hex MAC, e.g. "00:1A:2B:3C:4D:5E"
	GID                     string `yaml:"gid"`                // hex MAC-like group ID
	ClientLogicalAddressMin int    `yaml:"client_logical_address_min"`
	ClientLogicalAddressMax int    `yaml:"client_logical_address_max"`

	NodeType          string  `yaml:"node_type"`              // node | gateway; defaults to node
	MaxTCPSockets     int     `yaml:"max_tcp_sockets"`        // defaults to 15
	MaxDataSize       uint32  `yaml:"max_data_size"`          // max DoIP payload accepted; defaults to 4096
	PowerMode         *uint8  `yaml:"power_mode"`             // diagnostic power mode; defaults to 0x01 (ready)
	FurtherAction     uint8   `yaml:"further_action"`         // announcement further action required
	VINGIDSyncStatus  *uint8  `yaml:"vin_gid_sync_status"`    // optional announcement byte; nil omits it
	ActivationTypes   []uint8 `yaml:"activation_types"`       // supported routing activation types; defaults to 0x00, 0x01
	InitialInactivity int     `yaml:"initial_inactivity_ms"`  // close sockets without routing activation; defaults to 2000
	GeneralInactivity int     `yaml:"general_inactivity_ms"`  // close idle sockets; defaults to 300000
	AliveCheckTimeout int     `yaml:"alive_check_timeout_ms"` // wait for alive check answers; defaults to 500

	Announcement Announcement `yaml:"announcement"`
}

// Announcement configures the vehicle announcements sent on start-up.
type Announcement struct {
	Enabled        *bool  `yaml:"enabled"`          // defaults to true
	Count          int    `yaml:"count"`            // defaults to 3
	IntervalMs     int    `yaml:"interval_ms"`      // defaults to 500
	InitialDelayMs int    `yaml:"initial_delay_ms"` // delay before the first announcement
	Address        string `yaml:"address"`          // destination; defaults to 255.255.255.255
	Port           int    `yaml:"port"`             // destination port; defaults to udp_port
}

type Config struct {
	Server ServerConfig `yaml:"server"`
	ECU    ECU          `yaml:"ecu"`  // single ECU at server.logical_address
	ECUs   []ECU        `yaml:"ecus"` // several ECUs behind the DoIP entity (gateway)
}

// ECUList returns the ECUs behind the DoIP entity, each with its logical
// address: either the single `ecu` (at server.logical_address unless it sets
// its own) or every entry of `ecus`, which must have distinct addresses.
func (c *Config) ECUList() ([]ECU, error) {
	if len(c.ECUs) == 0 {
		e := c.ECU
		if e.LogicalAddress == 0 {
			e.LogicalAddress = c.Server.LogicalAddress
		}
		return []ECU{e}, nil
	}
	if !reflect.ValueOf(c.ECU).IsZero() {
		return nil, errors.New("use either ecu or ecus, not both")
	}
	seen := make(map[int]bool, len(c.ECUs))
	for i, e := range c.ECUs {
		if e.LogicalAddress <= 0 || e.LogicalAddress > 0xFFFF {
			return nil, fmt.Errorf("ecus[%d] (%s): logical_address must be in 0x0001-0xFFFF", i, e.Name)
		}
		if seen[e.LogicalAddress] {
			return nil, fmt.Errorf("ecus[%d] (%s): duplicate logical_address 0x%04X", i, e.Name, e.LogicalAddress)
		}
		seen[e.LogicalAddress] = true
	}
	return slices.Clone(c.ECUs), nil
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, err
	}
	// File paths in the configuration are relative to the configuration file.
	dir := filepath.Dir(path)
	cfg.ECU.resolvePaths(dir)
	for i := range cfg.ECUs {
		cfg.ECUs[i].resolvePaths(dir)
	}
	return cfg, nil
}

// resolvePaths makes the file paths of the ECU relative to dir.
func (e *ECU) resolvePaths(dir string) {
	if e.Memory != nil {
		e.Memory.resolvePaths(dir)
	}
	if ft := e.Services.RequestFileTransfer; ft != nil {
		resolve(dir, &ft.Root)
	}
	if a := e.Services.Authentication; a != nil {
		for i := range a.CACertificates {
			resolve(dir, &a.CACertificates[i])
		}
		resolve(dir, &a.ServerCertificate)
		resolve(dir, &a.ServerKey)
	}
}

// Parse decodes a YAML configuration document.
func Parse(data []byte) (*Config, error) {
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// resolve makes a relative path relative to dir.
func resolve(dir string, p *string) {
	if *p != "" && !filepath.IsAbs(*p) {
		*p = filepath.Join(dir, *p)
	}
}
