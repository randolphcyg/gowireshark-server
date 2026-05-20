package main

import "testing"

func TestCaptureTargetKeyDefaultsToLibpcap(t *testing.T) {
	got, err := captureTargetKey(captureBackendRequest{}, "en0")
	if err != nil || got != "en0" {
		t.Fatalf("got %q, err=%v", got, err)
	}
}

func TestCaptureTargetKeyForDPDKIsStable(t *testing.T) {
	got, err := captureTargetKey(captureBackendRequest{
		Backend: captureBackendDPDK,
		DPDK:    &dpdkCaptureOptions{PortID: 2, QueueIDs: []uint16{3, 1}},
	}, "")
	if err != nil || got != "dpdk:2:1,3" {
		t.Fatalf("got %q, err=%v", got, err)
	}
}

func TestDPDKConfigUsesMillisecondPollInterval(t *testing.T) {
	cfg := dpdkConfig(&dpdkCaptureOptions{PollIntervalMS: 5}, true)
	if cfg.PollInterval.Milliseconds() != 5 {
		t.Fatalf("unexpected poll interval: %v", cfg.PollInterval)
	}
}
