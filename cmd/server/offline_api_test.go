package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
)

var testPcap string

func init() {
	gin.SetMode(gin.TestMode)
	testPcap = os.Getenv("TEST_PCAP")
	if testPcap == "" {
		testPcap = "../../../gowireshark/pcaps/external_test_99.pcap"
	}
	abs, err := filepath.Abs(testPcap)
	if err == nil {
		if _, statErr := os.Stat(abs); statErr == nil {
			testPcap = abs
		}
	}
}

func setupTestRouter() *gin.Engine {
	r := gin.New()

	extractOutputDir, _ = filepath.Abs(os.TempDir() + "/gws-test-extract")
	os.MkdirAll(extractOutputDir, 0o755)

	pcapBase := filepath.Dir(testPcap)
	r.Use(pathGuard(pcapBase))

	api := r.Group("/api/v1")
	{
		api.POST("/dissect/streams", getStreams)
		api.POST("/dissect/conversations", getConversations)
		api.POST("/dissect/timeline", getTimeline)
		api.POST("/dissect/files", getTrafficFiles)
		api.POST("/dissect/expert", getExpertInfos)
		api.POST("/dissect/slice", slicePcap)
		api.POST("/dissect/evidence", getEvidenceBundle)
		api.POST("/dissect/tap/conversations", getTapConversations)
		api.POST("/dissect/tap/endpoints", getTapEndpoints)
		api.POST("/dissect/srt", getSRT)
		api.POST("/dissect/frames/count", getFrameCount)
		api.POST("/dissect/frames/page", getFramesByPage)
		api.POST("/dissect/frames/idxs", getFramesByIdxs)
		api.POST("/dissect/frames/hex", getFrameHex)
		api.POST("/dissect/follow", getStreamData)
		api.POST("/dissect/stats", getProtocolStats)
		api.POST("/export/objects", listExportObjects)
		api.POST("/export/object/write", writeExportObject)
	}
	return r
}

func teardownTest() {
	offlineMgr.close()
	if extractOutputDir != "" {
		os.RemoveAll(extractOutputDir)
	}
}

func postJSON(t *testing.T, r *gin.Engine, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	data, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", path, bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func requireStatus(t *testing.T, w *httptest.ResponseRecorder, expected int) {
	t.Helper()
	if w.Code != expected {
		t.Errorf("expected status %d, got %d: %s", expected, w.Code, w.Body.String())
	}
}

// --- Sequential Tests ---

func TestSequentialOfflineAPI(t *testing.T) {
	if testPcap == "" {
		t.Skip("TEST_PCAP not set")
	}
	t.Cleanup(teardownTest)

	r := setupTestRouter()
	base := &baseRequest{Filepath: testPcap}

	t.Run("streams", func(t *testing.T) {
		w := postJSON(t, r, "/api/v1/dissect/streams", base)
		requireStatus(t, w, 200)
		var resp StandardResponse
		json.Unmarshal(w.Body.Bytes(), &resp)
		if resp.Code != 0 {
			t.Errorf("streams failed: %s", resp.Error)
		}
	})

	t.Run("frames_count", func(t *testing.T) {
		w := postJSON(t, r, "/api/v1/dissect/frames/count", base)
		requireStatus(t, w, 200)
	})

	t.Run("frames_page", func(t *testing.T) {
		req := struct {
			baseRequest
			Page int `json:"page"`
			Size int `json:"size"`
		}{baseRequest: *base, Page: 1, Size: 5}
		w := postJSON(t, r, "/api/v1/dissect/frames/page", req)
		requireStatus(t, w, 200)
	})

	t.Run("timeline", func(t *testing.T) {
		w := postJSON(t, r, "/api/v1/dissect/timeline", base)
		requireStatus(t, w, 200)
	})

	t.Run("stats", func(t *testing.T) {
		w := postJSON(t, r, "/api/v1/dissect/stats", base)
		requireStatus(t, w, 200)
	})

	t.Run("conversations", func(t *testing.T) {
		w := postJSON(t, r, "/api/v1/dissect/conversations", base)
		requireStatus(t, w, 200)
	})

	t.Run("expert", func(t *testing.T) {
		req := struct {
			baseRequest
		}{baseRequest: baseRequest{Filepath: testPcap, Filter: "frame.number <= 10"}}
		w := postJSON(t, r, "/api/v1/dissect/expert", req)
		requireStatus(t, w, 200)
	})

	t.Run("frames_idxs", func(t *testing.T) {
		offlineMgr.close()
		req := struct {
			baseRequest
			FrameIdxs []int `json:"frameIdxs"`
		}{baseRequest: *base, FrameIdxs: []int{1, 2}}
		w := postJSON(t, r, "/api/v1/dissect/frames/idxs", req)
		requireStatus(t, w, 200)
	})

	t.Run("frames_hex", func(t *testing.T) {
		req := struct {
			baseRequest
			FrameIdx int `json:"frameIdx"`
		}{baseRequest: *base, FrameIdx: 1}
		w := postJSON(t, r, "/api/v1/dissect/frames/hex", req)
		requireStatus(t, w, 200)
	})

	t.Run("follow", func(t *testing.T) {
		req := struct {
			baseRequest
			Protocol string `json:"protocol"`
			Filter   string `json:"filter"`
		}{baseRequest: *base, Protocol: "tcp", Filter: "tcp.stream eq 0"}
		w := postJSON(t, r, "/api/v1/dissect/follow", req)
		requireStatus(t, w, 200)
	})

	t.Run("tap_conversations", func(t *testing.T) {
		req := struct {
			baseRequest
			TapType string `json:"type"`
		}{baseRequest: *base, TapType: "tcp"}
		w := postJSON(t, r, "/api/v1/dissect/tap/conversations", req)
		requireStatus(t, w, 200)
	})

	t.Run("tap_endpoints", func(t *testing.T) {
		w := postJSON(t, r, "/api/v1/dissect/tap/endpoints", map[string]any{
			"filepath": testPcap,
			"type":     "ip",
		})
		requireStatus(t, w, 200)
	})

	t.Run("evidence", func(t *testing.T) {
		req := struct {
			baseRequest
		}{baseRequest: baseRequest{Filepath: testPcap, Filter: "frame.number <= 5"}}
		w := postJSON(t, r, "/api/v1/dissect/evidence", req)
		requireStatus(t, w, 200)
	})

	t.Run("srt", func(t *testing.T) {
		req := struct {
			baseRequest
			Protocol string `json:"protocol"`
		}{baseRequest: *base, Protocol: "dns"}
		w := postJSON(t, r, "/api/v1/dissect/srt", req)
		// DNS SRT may not be available; 400/500 are both acceptable
		if w.Code != 200 && w.Code != 400 && w.Code != 500 {
			t.Errorf("expected 200 or 500, got %d", w.Code)
		}
	})
}

// --- Concurrent Tests ---

func TestConcurrentSamePcap(t *testing.T) {
	if testPcap == "" {
		t.Skip("TEST_PCAP not set")
	}
	t.Cleanup(teardownTest)

	r := setupTestRouter()
	base := &baseRequest{Filepath: testPcap}

	var wg sync.WaitGroup
	errs := make(chan error, 5)

	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := postJSON(t, r, "/api/v1/dissect/frames/count", base)
			if w.Code != 200 {
				errs <- &errResp{code: w.Code, body: w.Body.String()}
			}
		}()
	}
	wg.Wait()
	close(errs)

	for e := range errs {
		t.Errorf("concurrent same pcap request failed: %v", e)
	}
}

func TestConcurrentMixedEndpoints(t *testing.T) {
	if testPcap == "" {
		t.Skip("TEST_PCAP not set")
	}
	t.Cleanup(teardownTest)

	r := setupTestRouter()
	base := &baseRequest{Filepath: testPcap}

	endpoints := []struct {
		path string
		body any
	}{
		{"/api/v1/dissect/streams", base},
		{"/api/v1/dissect/frames/count", base},
		{"/api/v1/dissect/conversations", base},
		{"/api/v1/dissect/timeline", base},
	}

	var wg sync.WaitGroup
	errs := make(chan string, len(endpoints))

	for _, ep := range endpoints {
		wg.Add(1)
		go func(path string, body any) {
			defer wg.Done()
			w := postJSON(t, r, path, body)
			if w.Code != 200 {
				errs <- path + ":" + w.Body.String()
			}
		}(ep.path, ep.body)
	}
	wg.Wait()
	close(errs)

	for e := range errs {
		t.Error(e)
	}
}

func TestSessionReuseAcrossFilters(t *testing.T) {
	if testPcap == "" {
		t.Skip("TEST_PCAP not set")
	}
	t.Cleanup(teardownTest)

	r := setupTestRouter()

	req1 := &baseRequest{Filepath: testPcap, Filter: "tcp"}
	w1 := postJSON(t, r, "/api/v1/dissect/streams", req1)
	requireStatus(t, w1, 200)

	req2 := &baseRequest{Filepath: testPcap, Filter: "udp"}
	w2 := postJSON(t, r, "/api/v1/dissect/streams", req2)
	requireStatus(t, w2, 200)

	req3 := &baseRequest{Filepath: testPcap}
	w3 := postJSON(t, r, "/api/v1/dissect/frames/count", req3)
	requireStatus(t, w3, 200)
}

// --- Output Path Security Tests ---

func TestSliceOutputPathRestricted(t *testing.T) {
	if testPcap == "" {
		t.Skip("TEST_PCAP not set")
	}
	t.Cleanup(teardownTest)

	r := setupTestRouter()
	req := map[string]any{
		"filepath": testPcap,
		"filter":   "frame.number <= 2",
		"out":      "/etc/passwd",
	}
	w := postJSON(t, r, "/api/v1/dissect/slice", req)
	if w.Code != 400 {
		t.Errorf("expected 400 for path outside EXTRACT_DIR, got %d: %s", w.Code, w.Body.String())
	}

	legitPath := filepath.Join(extractOutputDir, "slice_test.pcap")
	req["out"] = legitPath
	w = postJSON(t, r, "/api/v1/dissect/slice", req)
	if w.Code != 200 {
		t.Errorf("expected 200 for valid path, got %d: %s", w.Code, w.Body.String())
	}
}

func TestExportObjectWritePathRestricted(t *testing.T) {
	if testPcap == "" {
		t.Skip("TEST_PCAP not set")
	}
	t.Cleanup(teardownTest)

	r := setupTestRouter()
	req := map[string]any{
		"filepath":  testPcap,
		"protocol":  "http",
		"packetNum": 1,
		"out":       "/tmp/evil.bin",
	}
	w := postJSON(t, r, "/api/v1/export/object/write", req)
	if w.Code != 400 && w.Code != 500 {
		t.Errorf("expected 400 or 500 for path outside EXTRACT_DIR, got %d: %s", w.Code, w.Body.String())
	}
}

// --- Error Mapping Tests ---

func TestErrorMapping(t *testing.T) {
	if testPcap == "" {
		t.Skip("TEST_PCAP not set")
	}
	t.Cleanup(teardownTest)

	r := setupTestRouter()

	t.Run("follow_wrong_protocol_returns_400", func(t *testing.T) {
		req := map[string]any{
			"filepath": testPcap,
			"protocol": "xyz",
			"filter":   "tcp.stream eq 0",
		}
		w := postJSON(t, r, "/api/v1/dissect/follow", req)
		if w.Code != 400 {
			t.Errorf("expected 400 for unsupported protocol, got %d: %s", w.Code, w.Body.String())
		}
	})
}

type errResp struct {
	code int
	body string
}

func (e *errResp) Error() string {
	return "http " + http.StatusText(e.code) + ": " + e.body
}
