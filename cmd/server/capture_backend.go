package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/randolphcyg/gocapture"
	capturedpdk "github.com/randolphcyg/gocapture/dpdk"
	capturelibpcap "github.com/randolphcyg/gocapture/libpcap"
)

const (
	captureBackendLibpcap = "libpcap"
	captureBackendDPDK    = "dpdk"
)

type dpdkCaptureOptions struct {
	EALArgs          []string `json:"ealArgs"`
	PortID           uint16   `json:"portId"`
	QueueID          uint16   `json:"queueId"`
	QueueIDs         []uint16 `json:"queueIds"`
	RXQueues         uint16   `json:"rxQueues"`
	RXDescriptors    uint16   `json:"rxDescriptors"`
	MemPoolName      string   `json:"memPoolName"`
	MemPoolSize      uint32   `json:"memPoolSize"`
	MemPoolCacheSize uint32   `json:"memPoolCacheSize"`
	DataRoomSize     uint16   `json:"dataRoomSize"`
	BurstSize        uint16   `json:"burstSize"`
	BufferSize       int      `json:"bufferSize"`
	BatchBufferSize  int      `json:"batchBufferSize"`
	PollIntervalMS   int      `json:"pollIntervalMs"`
}

type captureBackendRequest struct {
	Backend string              `json:"backend"`
	DPDK    *dpdkCaptureOptions `json:"dpdk,omitempty"`
}

func normalizeBackend(raw string) string {
	if raw == "" {
		return captureBackendLibpcap
	}
	return strings.ToLower(raw)
}

func captureTargetKey(backend captureBackendRequest, interfaceName string) (string, error) {
	switch normalizeBackend(backend.Backend) {
	case captureBackendLibpcap:
		if interfaceName == "" {
			return "", fmt.Errorf("interface is required for libpcap")
		}
		return interfaceName, nil
	case captureBackendDPDK:
		return dpdkSessionKey(dpdkConfig(backend.DPDK, true)), nil
	default:
		return "", fmt.Errorf("unsupported capture backend %q", backend.Backend)
	}
}

func openCaptureStream(ctx context.Context, backend captureBackendRequest, interfaceName, filter string, promisc bool, timeout time.Duration) (string, gocapture.PacketStream, error) {
	switch normalizeBackend(backend.Backend) {
	case captureBackendLibpcap:
		if interfaceName == "" {
			return "", nil, fmt.Errorf("interface is required for libpcap")
		}
		stream, err := capturelibpcap.NewSource(capturelibpcap.Config{
			Interface:   interfaceName,
			Promiscuous: promisc,
			Timeout:     timeout,
			Filter:      filter,
		}).Open(ctx)
		return interfaceName, stream, err
	case captureBackendDPDK:
		if filter != "" {
			return "", nil, fmt.Errorf("display/BPF filters are not supported by the dpdk backend yet")
		}
		cfg := dpdkConfig(backend.DPDK, promisc)
		stream, err := capturedpdk.NewSource(cfg).Open(ctx)
		return dpdkSessionKey(cfg), stream, err
	default:
		return "", nil, fmt.Errorf("unsupported capture backend %q", backend.Backend)
	}
}

func listCaptureTargets(ctx context.Context, backend string, ealArgs []string) (any, error) {
	switch normalizeBackend(backend) {
	case captureBackendLibpcap:
		return capturelibpcap.Interfaces()
	case captureBackendDPDK:
		if len(ealArgs) == 0 {
			ealArgs = defaultDPDKEALArgs()
		}
		ports, err := capturedpdk.Ports(ctx, ealArgs...)
		if errors.Is(err, gocapture.ErrBackendUnavailable) {
			return []capturedpdk.Port{}, nil
		}
		return ports, err
	default:
		return nil, fmt.Errorf("unsupported capture backend %q", backend)
	}
}

func dpdkConfig(opts *dpdkCaptureOptions, promisc bool) capturedpdk.Config {
	cfg := capturedpdk.Config{Promiscuous: promisc, EALArgs: defaultDPDKEALArgs()}
	if opts == nil {
		return cfg
	}
	if len(opts.EALArgs) > 0 {
		cfg.EALArgs = append([]string(nil), opts.EALArgs...)
	}
	cfg.PortID = opts.PortID
	cfg.QueueID = opts.QueueID
	cfg.QueueIDs = append([]uint16(nil), opts.QueueIDs...)
	cfg.RXQueues = opts.RXQueues
	cfg.RXDescriptors = opts.RXDescriptors
	cfg.MemPoolName = opts.MemPoolName
	cfg.MemPoolSize = opts.MemPoolSize
	cfg.MemPoolCacheSize = opts.MemPoolCacheSize
	cfg.DataRoomSize = opts.DataRoomSize
	cfg.BurstSize = opts.BurstSize
	cfg.BufferSize = opts.BufferSize
	cfg.BatchBufferSize = opts.BatchBufferSize
	if opts.PollIntervalMS > 0 {
		cfg.PollInterval = time.Duration(opts.PollIntervalMS) * time.Millisecond
	}
	return cfg
}

func defaultDPDKEALArgs() []string {
	if raw := strings.TrimSpace(os.Getenv("DPDK_EAL_ARGS")); raw != "" {
		return append([]string{"gowireshark-server"}, strings.Fields(raw)...)
	}
	return []string{"gowireshark-server"}
}

func dpdkSessionKey(cfg capturedpdk.Config) string {
	queues := append([]uint16(nil), cfg.QueueIDs...)
	if len(queues) == 0 {
		queues = []uint16{cfg.QueueID}
	}
	sort.Slice(queues, func(i, j int) bool { return queues[i] < queues[j] })
	parts := make([]string, len(queues))
	for i, q := range queues {
		parts[i] = strconv.Itoa(int(q))
	}
	return fmt.Sprintf("dpdk:%d:%s", cfg.PortID, strings.Join(parts, ","))
}
