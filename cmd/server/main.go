package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gin-gonic/gin"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/randolphcyg/gocapture"
	capturedpdk "github.com/randolphcyg/gocapture/dpdk"
	capturelibpcap "github.com/randolphcyg/gocapture/libpcap"
	"github.com/randolphcyg/gowireshark"
	"github.com/randolphcyg/gowireshark/analysis"
)

var (
	extractOutputDir string

	// Populated by ldflags at build time.
	Version   = "dev"
	BuildTime = "unknown"
	GitCommit = "unknown"
)

func main() {
	r := gin.Default()

	// Health check (no auth, for K8s/Docker probes)
	r.GET("/health", func(c *gin.Context) {
		c.JSON(200, gin.H{"status": "ok"})
	})

	// Auth middleware
	authToken := os.Getenv("AUTH_TOKEN")
	if authToken == "" {
		log.Fatalf("AUTH_TOKEN environment variable must be set")
	}
	r.Use(authMiddleware(authToken))
	slog.Info("Token authentication enabled")

	// Path restriction: only allow files under PCAP_BASE_DIR
	// Default: ./pcaps relative to working directory (use /app/pcaps in Docker via env)
	pcapBaseDir := os.Getenv("PCAP_BASE_DIR")
	if pcapBaseDir == "" {
		pcapBaseDir = "./pcaps"
	}
	// Resolve relative path
	if !filepath.IsAbs(pcapBaseDir) {
		abs, err := filepath.Abs(pcapBaseDir)
		if err != nil {
			slog.Warn("resolve PCAP_BASE_DIR failed, using original", "error", err)
		} else {
			pcapBaseDir = abs
		}
	}
	r.Use(pathGuard(pcapBaseDir))

	// File extraction output directory
	extractDir := os.Getenv("EXTRACT_DIR")
	if extractDir == "" {
		extractDir = os.Getenv("EXTRACT_FILE_DIR")
	}
	if extractDir == "" {
		extractDir = "./extracted_files"
	}
	if !filepath.IsAbs(extractDir) {
		abs, err := filepath.Abs(extractDir)
		if err != nil {
			slog.Warn("resolve extract dir failed, using original", "error", err)
		} else {
			extractDir = abs
		}
	}
	extractOutputDir = extractDir

	// Request timeout
	timeoutStr := os.Getenv("REQUEST_TIMEOUT")
	timeout := 120 * time.Second
	if d, err := time.ParseDuration(timeoutStr); err == nil && d > 0 {
		timeout = d
	}
	r.Use(timeoutMiddleware(timeout))

	// Body size limit (defense in depth, nginx also enforces client_max_body_size)
	r.Use(maxBodySize(100 << 20)) // 100 MB safety net; upload validates separately

	// Rate limiting (10 req/s per IP, burst 20)
	r.Use(rateLimit(10, 20))

	api := r.Group("/api/v1")
	{
		// System
		api.GET("/version", getWiresharkVersion)
		api.GET("/interfaces", getInterfaces)
		api.POST("/filter/validate", validateFilter)
		api.POST("/filter/validate-detailed", validateFilterDetailed)
		api.GET("/filter/suggest", suggestFilter)

		// Metadata
		api.GET("/metadata/protocols", getProtocols)
		api.GET("/metadata/fields", getFields)
		api.GET("/metadata/field/:name", getField)

		// Frame Dissection (offline pcap analysis)
		api.POST("/dissect/frames", getAllFrames)
		api.POST("/dissect/frames/stream", streamAllFrames)
		api.POST("/dissect/frames/page", getFramesByPage)
		api.POST("/dissect/frames/idxs", getFramesByIdxs)
		api.POST("/dissect/frames/count", getFrameCount)
		api.POST("/dissect/frames/hex", getFrameHex)

		// Stream Follow (TCP/UDP stream reassembly)
		api.POST("/dissect/follow", getStreamData)

		// Traffic map
		api.POST("/dissect/streams", getStreams)
		api.POST("/dissect/conversations", getConversations)
		api.POST("/dissect/timeline", getTimeline)
		api.POST("/dissect/files", getTrafficFiles)

		// Expert & Evidence
		api.POST("/dissect/expert", getExpertInfos)
		api.POST("/dissect/slice", slicePcap)
		api.POST("/dissect/evidence", getEvidenceBundle)

		// Tap & SRT
		api.POST("/dissect/tap/conversations", getTapConversations)
		api.POST("/dissect/tap/endpoints", getTapEndpoints)
		api.POST("/dissect/srt", getSRT)

		// Export objects
		api.POST("/export/objects", listExportObjects)
		api.POST("/export/object/write", writeExportObject)

		// Statistics
		api.POST("/dissect/stats", getProtocolStats)

		// File Extraction
		api.POST("/extract/files", extractFiles)
		api.DELETE("/extract/files", cleanExtractedFiles)

		// Export
		api.POST("/export/frames", exportFramesToFile)

		// PCAP Upload
		api.POST("/upload", uploadPcap)

		// Live Capture (online)
		api.POST("/capture/start", startCapture)
		api.POST("/capture/stop", stopCapture)
		api.POST("/capture/to-pcap", captureToFile)
		api.GET("/capture/stream/:interface", streamCapture)
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = "8090"
	}

	srv := &http.Server{
		Addr:    ":" + port,
		Handler: r,
	}

	// Graceful shutdown
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("Server failed", "error", err)
			os.Exit(1)
		}
	}()

	slog.Info("Server starting", "port", port, "pcapBaseDir", pcapBaseDir, "extractDir", extractDir, "version", Version, "gitCommit", GitCommit)

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	slog.Info("Shutting down server...")
	cancelAllCaptures()
	offlineMgr.close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		slog.Error("Server forced to shutdown", "error", err)
	}
	slog.Info("Server exited")
}

// --- Request DTOs ---

type baseRequest struct {
	Filepath       string                            `json:"filepath" binding:"required"`
	IsDebug        bool                              `json:"isDebug"`
	IgnoreErr      bool                              `json:"ignoreErr"`
	Filter         string                            `json:"filter"`
	DecodeAs       []gowireshark.DecodeAsRule        `json:"decodeAs"`
	Preferences    []gowireshark.Preference          `json:"preferences"`
	Profile        string                            `json:"profile"`
	ParseMode      string                            `json:"parseMode"`
	SelectedLayers []string                          `json:"selectedLayers"`
	OutputFields   []string                          `json:"outputFields"`
	Compact        bool                              `json:"compact"`
	RawJSON        bool                              `json:"rawJSON"`
	NameResolution *gowireshark.NameResolutionConfig `json:"nameResolution"`
}

func (r baseRequest) toOptions() []gowireshark.Option {
	var opts []gowireshark.Option
	if r.IsDebug {
		opts = append(opts, gowireshark.WithDebug(true))
	}
	if r.IgnoreErr {
		opts = append(opts, gowireshark.WithIgnoreErrors(true))
	}
	if r.Filter != "" {
		opts = append(opts, gowireshark.WithDisplayFilter(r.Filter))
	}
	if len(r.DecodeAs) > 0 {
		opts = append(opts, gowireshark.WithDecodeAs(r.DecodeAs))
	}
	if len(r.Preferences) > 0 {
		opts = append(opts, gowireshark.WithPreferences(r.Preferences))
	}
	switch r.ParseMode {
	case "raw":
		opts = append(opts, gowireshark.WithParseMode(gowireshark.ParseRawLayers))
	case "base":
		opts = append(opts, gowireshark.WithParseMode(gowireshark.ParseBaseLayers))
	case "selected":
		opts = append(opts, gowireshark.WithParseMode(gowireshark.ParseSelectedLayers))
	}
	if len(r.SelectedLayers) > 0 {
		opts = append(opts, gowireshark.WithSelectedLayers(r.SelectedLayers))
	}
	if len(r.OutputFields) > 0 {
		opts = append(opts, gowireshark.WithOutputFields(r.OutputFields))
	}
	if r.Compact {
		opts = append(opts, gowireshark.WithCompactJSON(true))
	}
	if r.RawJSON {
		opts = append(opts, gowireshark.WithRawJSON(true))
	}
	if r.Profile != "" {
		opts = append(opts, gowireshark.WithProfile(r.Profile))
	}
	if r.NameResolution != nil {
		opts = append(opts, gowireshark.WithNameResolution(*r.NameResolution))
	}
	return opts
}

func (r baseRequest) toSessionOpts() []gowireshark.Option {
	var opts []gowireshark.Option
	if r.IsDebug {
		opts = append(opts, gowireshark.WithDebug(true))
	}
	if r.IgnoreErr {
		opts = append(opts, gowireshark.WithIgnoreErrors(true))
	}
	if len(r.DecodeAs) > 0 {
		opts = append(opts, gowireshark.WithDecodeAs(r.DecodeAs))
	}
	if len(r.Preferences) > 0 {
		opts = append(opts, gowireshark.WithPreferences(r.Preferences))
	}
	if r.Profile != "" {
		opts = append(opts, gowireshark.WithProfile(r.Profile))
	}
	switch r.ParseMode {
	case "raw":
		opts = append(opts, gowireshark.WithParseMode(gowireshark.ParseRawLayers))
	case "base":
		opts = append(opts, gowireshark.WithParseMode(gowireshark.ParseBaseLayers))
	case "selected":
		opts = append(opts, gowireshark.WithParseMode(gowireshark.ParseSelectedLayers))
	}
	if len(r.SelectedLayers) > 0 {
		opts = append(opts, gowireshark.WithSelectedLayers(r.SelectedLayers))
	}
	if len(r.OutputFields) > 0 {
		opts = append(opts, gowireshark.WithOutputFields(r.OutputFields))
	}
	if r.Compact {
		opts = append(opts, gowireshark.WithCompactJSON(true))
	}
	if r.RawJSON {
		opts = append(opts, gowireshark.WithRawJSON(true))
	}
	if r.NameResolution != nil {
		opts = append(opts, gowireshark.WithNameResolution(*r.NameResolution))
	}
	return opts
}

// --- Offline Session Manager ---
// libwireshark permits only one active Session per process.
// The manager serializes offline analysis and caches the active session.

type offlineSessionManager struct {
	mu      sync.Mutex
	session *gowireshark.Session
	key     string
}

var offlineMgr = &offlineSessionManager{}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (m *offlineSessionManager) sessionKey(req baseRequest) string {
	h := sha256.New()
	h.Write([]byte(req.Filepath))
	h.Write([]byte{byte(boolToInt(req.IsDebug))})
	h.Write([]byte{byte(boolToInt(req.IgnoreErr))})
	if data, err := sonic.Marshal(req.DecodeAs); err == nil {
		h.Write(data)
	}
	if data, err := sonic.Marshal(req.Preferences); err == nil {
		h.Write(data)
	}
	h.Write([]byte(req.Profile))
	h.Write([]byte(req.ParseMode))
	if data, err := sonic.Marshal(req.SelectedLayers); err == nil {
		h.Write(data)
	}
	if data, err := sonic.Marshal(req.NameResolution); err == nil {
		h.Write(data)
	}
	h.Write([]byte{byte(boolToInt(req.RawJSON))})
	return fmt.Sprintf("%x", h.Sum(nil))
}

func (m *offlineSessionManager) Do(req baseRequest, fn func(s *gowireshark.Session) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := m.sessionKey(req)
	if m.session == nil || m.key != key {
		if m.session != nil {
			m.session.Close()
		}
		s, err := gowireshark.OpenSessionContext(context.Background(), req.Filepath, req.toSessionOpts()...)
		if err != nil {
			m.session = nil
			m.key = ""
			return err
		}
		m.session = s
		m.key = key
	}

	return fn(m.session)
}

func (m *offlineSessionManager) DoFree(fn func() error) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.session != nil {
		m.session.Close()
		m.session = nil
		m.key = ""
	}

	return fn()
}

func (m *offlineSessionManager) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.session != nil {
		m.session.Close()
		m.session = nil
		m.key = ""
	}
}

// --- Additional Request DTOs ---

type dissectStreamsRequest struct {
	baseRequest
}

type dissectConversationsRequest struct {
	baseRequest
}

type dissectTimelineRequest struct {
	baseRequest
}

type dissectFilesRequest struct {
	baseRequest
}

type dissectExpertRequest struct {
	baseRequest
}

type dissectSliceRequest struct {
	baseRequest
	Indices string `json:"indices"`
	Out     string `json:"out"`
}

type dissectEvidenceRequest struct {
	baseRequest
}

type dissectTapRequest struct {
	baseRequest
	TapType string `json:"type" binding:"required"` // tcp|udp|ip|eth
}

type dissectSRTRequest struct {
	baseRequest
	Protocol string `json:"protocol" binding:"required"`
}

type exportObjectsRequest struct {
	baseRequest
	Protocol string `json:"protocol" binding:"required"`
}

type exportObjectWriteRequest struct {
	baseRequest
	Protocol  string `json:"protocol" binding:"required"`
	PacketNum int    `json:"packetNum" binding:"required"`
	Out       string `json:"out" binding:"required"`
}

type pageRequest struct {
	baseRequest
	Page int `json:"page"`
	Size int `json:"size"`
}

type idxsRequest struct {
	baseRequest
	FrameIdxs []int `json:"frameIdxs" binding:"required"`
}

type hexRequest struct {
	baseRequest
	FrameIdx int `json:"frameIdx" binding:"required"`
}

type followRequest struct {
	baseRequest
	Protocol string `json:"protocol" binding:"required"` // "tcp" or "udp"
}

type filterValidateRequest struct {
	Filter string `json:"filter" binding:"required"`
}

type extractRequest struct {
	baseRequest
	CleanBefore bool `json:"cleanBefore"`
}

type exportRequest struct {
	baseRequest
	Format     string `json:"format" binding:"required"` // "json" or "csv"
	OutputPath string `json:"outputPath"`                // optional, auto-generated if empty
}

type captureToFileRequest struct {
	captureBackendRequest
	Interface   string `json:"interface"`
	Filter      string `json:"filter"`
	PacketCount int    `json:"packetCount"` // default: 100
	Duration    int    `json:"duration"`    // max seconds, default: 10
	Promisc     *bool  `json:"promisc"`     // default: true
	OutputPath  string `json:"outputPath"`  // optional, auto-generated if empty
}

// --- Response DTOs ---

type StandardResponse struct {
	Code  int    `json:"code"`
	Msg   string `json:"msg"`
	Data  any    `json:"data,omitempty"`
	Error string `json:"error,omitempty"`
}

type ListData struct {
	List  any `json:"list"`
	Total int `json:"total"`
}

type PageData struct {
	List    any  `json:"list"`
	Total   int  `json:"total"`
	HasMore bool `json:"hasMore"`
	Page    int  `json:"page"`
	Size    int  `json:"size"`
}

// --- System Handlers ---

func getWiresharkVersion(c *gin.Context) {
	v, err := gowireshark.RuntimeVersion(c.Request.Context())
	if err != nil {
		HandleError(c, http.StatusInternalServerError, "version info failed", err)
		return
	}
	Success(c, gin.H{"version": v})
}

func getInterfaces(c *gin.Context) {
	backend := c.Query("backend")
	targets, err := listCaptureTargets(c.Request.Context(), backend, nil)
	if err != nil {
		HandleError(c, http.StatusInternalServerError, "failed to get capture targets", err)
		return
	}
	switch list := targets.(type) {
	case []capturelibpcap.Interface:
		Success(c, ListData{List: list, Total: len(list)})
	case []capturedpdk.Port:
		Success(c, ListData{List: list, Total: len(list)})
	default:
		Success(c, ListData{List: targets, Total: 0})
	}
}

func validateFilter(c *gin.Context) {
	var req filterValidateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}

	if err := gowireshark.ValidateFilter(req.Filter); err != nil {
		Success(c, gin.H{"valid": false, "error": err.Error()})
		return
	}

	Success(c, gin.H{"valid": true})
}

func validateFilterDetailed(c *gin.Context) {
	var req filterValidateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}

	result, err := gowireshark.ValidateDisplayFilterDetailed(req.Filter)
	if err != nil {
		HandleError(c, http.StatusInternalServerError, "filter validation failed", err)
		return
	}

	Success(c, result)
}

func suggestFilter(c *gin.Context) {
	prefix := c.Query("prefix")
	limitStr := c.Query("limit")
	limit := 20
	if limitStr != "" {
		if n, err := fmt.Sscanf(limitStr, "%d", &limit); err != nil || n != 1 {
			limit = 20
		}
	}

	if prefix == "" {
		HandleError(c, http.StatusBadRequest, "prefix is required", fmt.Errorf("prefix query param required"))
		return
	}

	fields, err := gowireshark.RuntimeSuggestFields(c.Request.Context(), prefix, limit)
	if err != nil {
		HandleError(c, http.StatusInternalServerError, "suggest fields failed", err)
		return
	}

	names := make([]string, len(fields))
	for i, f := range fields {
		names[i] = f.Abbrev
	}

	Success(c, ListData{List: names, Total: len(names)})
}

// --- Metadata Handlers ---

func getProtocols(c *gin.Context) {
	protos, err := gowireshark.RuntimeProtocols(c.Request.Context())
	if err != nil {
		HandleError(c, http.StatusInternalServerError, "protocols failed", err)
		return
	}
	Success(c, ListData{List: protos, Total: len(protos)})
}

func getFields(c *gin.Context) {
	fields, err := gowireshark.RuntimeFields(c.Request.Context())
	if err != nil {
		HandleError(c, http.StatusInternalServerError, "fields failed", err)
		return
	}
	Success(c, ListData{List: fields, Total: len(fields)})
}

func getField(c *gin.Context) {
	name := c.Param("name")
	if name == "" {
		HandleError(c, http.StatusBadRequest, "field name required", fmt.Errorf("empty name"))
		return
	}

	info, err := gowireshark.FieldInfo(name)
	if err != nil {
		HandleError(c, http.StatusNotFound, "field not found", err)
		return
	}

	Success(c, info)
}

// --- Frame Dissection Handlers ---

func getFrameCount(c *gin.Context) {
	var req baseRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}
	err := offlineMgr.Do(req, func(s *gowireshark.Session) error {
		count, err := s.FrameCount(gowireshark.Query{Filter: req.Filter})
		if err != nil {
			return err
		}
		Success(c, gin.H{"count": count})
		return nil
	})
	if err != nil {
		HandleError(c, mapError(err), "count frames failed", err)
	}
}

func getAllFrames(c *gin.Context) {
	var req baseRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}

	// If client accepts NDJSON, use streaming path directly
	if c.GetHeader("Accept") == "application/x-ndjson" {
		c.Header("Content-Type", "application/x-ndjson")
		c.Status(200)
		err := offlineMgr.Do(req, func(s *gowireshark.Session) error {
			_, err := s.WriteFrames(gowireshark.Query{Filter: req.Filter}, c.Writer)
			return err
		})
		if err != nil {
			slog.Error("stream interrupted", "error", err)
		}
		return
	}

	// For non-NDJSON, use Frames free function (no Session equivalent) via DoFree
	err := offlineMgr.DoFree(func() error {
		frames, err := gowireshark.Frames(req.Filepath, req.toOptions()...)
		if err != nil {
			return err
		}

		if len(frames) > 1000 {
			c.Header("Content-Type", "application/x-ndjson")
			c.Header("X-Total-Count", fmt.Sprintf("%d", len(frames)))
			c.Status(200)
			for _, frame := range frames {
				data, marshalErr := sonic.Marshal(frame)
				if marshalErr != nil {
					continue
				}
				if _, writeErr := c.Writer.Write(data); writeErr != nil {
					break
				}
				if _, writeErr := c.Writer.Write([]byte("\n")); writeErr != nil {
					break
				}
			}
			c.Writer.Flush()
			return nil
		}

		Success(c, ListData{List: frames, Total: len(frames)})
		return nil
	})
	if err != nil {
		HandleError(c, mapError(err), "parse failed", err)
	}
}

func streamAllFrames(c *gin.Context) {
	var req baseRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}
	c.Header("Content-Type", "application/x-ndjson")
	c.Status(200)
	err := offlineMgr.Do(req, func(s *gowireshark.Session) error {
		_, err := s.WriteFrames(gowireshark.Query{Filter: req.Filter}, c.Writer)
		return err
	})
	if err != nil {
		slog.Error("stream interrupted", "error", err)
	}
}

const maxPageSize = 500

func getFramesByPage(c *gin.Context) {
	var req pageRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}
	if req.Page < 1 {
		req.Page = 1
	}
	if req.Size < 1 {
		req.Size = 20
	}
	if req.Size > maxPageSize {
		req.Size = maxPageSize
		c.Header("X-Page-Size-Capped", fmt.Sprintf("requested size exceeded max %d, capped", maxPageSize))
	}
	err := offlineMgr.Do(req.baseRequest, func(s *gowireshark.Session) error {
		frames, hasMore, err := s.FramesPage(gowireshark.Query{Filter: req.Filter}, req.Page, req.Size)
		if err != nil {
			return err
		}
		Success(c, PageData{
			List:    frames,
			Total:   len(frames),
			HasMore: hasMore,
			Page:    req.Page,
			Size:    req.Size,
		})
		return nil
	})
	if err != nil {
		HandleError(c, mapError(err), "parse page failed", err)
	}
}

func getFramesByIdxs(c *gin.Context) {
	var req idxsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}
	if len(req.FrameIdxs) > 1000 {
		HandleError(c, http.StatusBadRequest, "too many frame indices", fmt.Errorf("max 1000, got %d", len(req.FrameIdxs)))
		return
	}
	err := offlineMgr.Do(req.baseRequest, func(s *gowireshark.Session) error {
		frames, err := s.Frames(req.FrameIdxs)
		if err != nil {
			return err
		}
		Success(c, ListData{List: frames, Total: len(frames)})
		return nil
	})
	if err != nil {
		HandleError(c, mapError(err), "parse frames by idxs failed", err)
	}
}

func getFrameHex(c *gin.Context) {
	var req hexRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}
	err := offlineMgr.Do(req.baseRequest, func(s *gowireshark.Session) error {
		hexData, err := s.HexData(req.FrameIdx)
		if err != nil {
			return err
		}
		Success(c, hexData)
		return nil
	})
	if err != nil {
		HandleError(c, mapError(err), "parse hex failed", err)
	}
}

// --- Stream Follow Handler ---

func getStreamData(c *gin.Context) {
	var req followRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}

	err := offlineMgr.Do(req.baseRequest, func(s *gowireshark.Session) error {
		res, err := s.FollowStream(gowireshark.Query{Filter: req.Filter}, req.Protocol)
		if err != nil {
			return err
		}
		Success(c, res)
		return nil
	})
	if err != nil {
		HandleError(c, mapError(err), "follow stream failed", err)
	}
}

// --- Traffic Map Handlers ---

func getStreams(c *gin.Context) {
	var req dissectStreamsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}

	err := offlineMgr.Do(req.baseRequest, func(s *gowireshark.Session) error {
		streams, err := s.Streams(gowireshark.Query{Filter: req.Filter})
		if err != nil {
			return err
		}

		type streamOut struct {
			gowireshark.StreamSummary
			Followable   bool   `json:"followable"`
			FollowFilter string `json:"followFilter,omitempty"`
		}
		out := make([]streamOut, len(streams))
		for i, st := range streams {
			out[i] = streamOut{
				StreamSummary: st,
				Followable:    st.StreamID >= 0,
			}
			if st.StreamID >= 0 {
				out[i].FollowFilter = fmt.Sprintf("%s.stream eq %d", st.Protocol, st.StreamID)
			}
		}

		Success(c, ListData{List: out, Total: len(out)})
		return nil
	})
	if err != nil {
		HandleError(c, mapError(err), "streams failed", err)
	}
}

func getConversations(c *gin.Context) {
	var req dissectConversationsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}

	err := offlineMgr.Do(req.baseRequest, func(s *gowireshark.Session) error {
		convs, err := s.Conversations(gowireshark.Query{Filter: req.Filter})
		if err != nil {
			return err
		}
		Success(c, ListData{List: convs, Total: len(convs)})
		return nil
	})
	if err != nil {
		HandleError(c, mapError(err), "conversations failed", err)
	}
}

func getTimeline(c *gin.Context) {
	var req dissectTimelineRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}
	err := offlineMgr.DoFree(func() error {
		timeline, err := gowireshark.Timeline(req.Filepath, req.toOptions()...)
		if err != nil {
			return err
		}
		Success(c, timeline)
		return nil
	})
	if err != nil {
		HandleError(c, mapError(err), "timeline failed", err)
	}
}

func getTrafficFiles(c *gin.Context) {
	var req dissectFilesRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}
	err := offlineMgr.DoFree(func() error {
		files, err := gowireshark.Files(req.Filepath)
		if err != nil {
			return err
		}
		Success(c, ListData{List: files, Total: len(files)})
		return nil
	})
	if err != nil {
		HandleError(c, mapError(err), "files failed", err)
	}
}

// --- Expert & Evidence Handlers ---

func getExpertInfos(c *gin.Context) {
	var req dissectExpertRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}

	err := offlineMgr.Do(req.baseRequest, func(s *gowireshark.Session) error {
		infos, err := s.ExpertInfos(gowireshark.Query{Filter: req.Filter})
		if err != nil {
			return err
		}
		Success(c, ListData{List: infos, Total: len(infos)})
		return nil
	})
	if err != nil {
		HandleError(c, mapError(err), "expert infos failed", err)
	}
}

func slicePcap(c *gin.Context) {
	var req dissectSliceRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}
	if req.Out == "" {
		HandleError(c, http.StatusBadRequest, "out is required", fmt.Errorf("out path required"))
		return
	}
	outPath, err := sanitizeOutputPath(req.Out)
	if err != nil {
		HandleError(c, http.StatusBadRequest, "invalid output path", err)
		return
	}
	var selector gowireshark.FrameSelector
	if req.Indices != "" {
		var idxs []int
		for _, s := range strings.Split(req.Indices, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(s))
			if err != nil {
				HandleError(c, http.StatusBadRequest, "invalid index", fmt.Errorf("invalid index: %s", s))
				return
			}
			idxs = append(idxs, n)
		}
		selector = gowireshark.FrameSelector{Indices: idxs}
	} else if req.Filter != "" {
		selector = gowireshark.FrameSelector{Filter: req.Filter}
	} else {
		HandleError(c, http.StatusBadRequest, "filter or indices required", fmt.Errorf("either filter or indices required"))
		return
	}
	err = offlineMgr.DoFree(func() error {
		var buf bytes.Buffer
		n, err := gowireshark.WritePcapSlice(req.Filepath, &buf, selector, req.toOptions()...)
		if err != nil {
			return err
		}
		if err := os.WriteFile(outPath, buf.Bytes(), 0o644); err != nil {
			return err
		}
		count, _ := gowireshark.FrameCount(req.Out)
		Success(c, gin.H{"output": outPath, "frames": count, "sourceFrames": n})
		return nil
	})
	if err != nil {
		HandleError(c, mapError(err), "slice failed", err)
	}
}

func getEvidenceBundle(c *gin.Context) {
	var req dissectEvidenceRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}
	err := offlineMgr.DoFree(func() error {
		bundle, err := gowireshark.BuildEvidenceBundle(req.Filepath, gowireshark.FrameSelector{Filter: req.Filter})
		if err != nil {
			return err
		}
		Success(c, bundle)
		return nil
	})
	if err != nil {
		HandleError(c, mapError(err), "evidence bundle failed", err)
	}
}

// --- Tap & SRT Handlers ---

func getTapConversations(c *gin.Context) {
	var req dissectTapRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}
	err := offlineMgr.Do(req.baseRequest, func(s *gowireshark.Session) error {
		result, err := s.TapConversations(req.TapType, gowireshark.Query{Filter: req.Filter})
		if err != nil {
			return err
		}
		Success(c, result)
		return nil
	})
	if err != nil {
		HandleError(c, mapError(err), "tap conversations failed", err)
	}
}

func getTapEndpoints(c *gin.Context) {
	var req dissectTapRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}
	err := offlineMgr.Do(req.baseRequest, func(s *gowireshark.Session) error {
		result, err := s.TapEndpoints(req.TapType, gowireshark.Query{Filter: req.Filter})
		if err != nil {
			return err
		}
		Success(c, result)
		return nil
	})
	if err != nil {
		HandleError(c, mapError(err), "tap endpoints failed", err)
	}
}

func getSRT(c *gin.Context) {
	var req dissectSRTRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}

	err := offlineMgr.Do(req.baseRequest, func(s *gowireshark.Session) error {
		result, err := s.ServiceResponseTimes(req.Protocol, gowireshark.Query{Filter: req.Filter})
		if err != nil {
			return err
		}
		Success(c, result)
		return nil
	})
	if err != nil {
		HandleError(c, mapError(err), "srt failed", err)
	}
}

// --- Export Object Handlers ---

func listExportObjects(c *gin.Context) {
	var req exportObjectsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}

	err := offlineMgr.Do(req.baseRequest, func(s *gowireshark.Session) error {
		objs, err := s.ExportObjects(req.Protocol, gowireshark.Query{Filter: req.Filter})
		if err != nil {
			return err
		}
		Success(c, ListData{List: objs, Total: len(objs)})
		return nil
	})
	if err != nil {
		HandleError(c, mapError(err), "export objects failed", err)
	}
}

func writeExportObject(c *gin.Context) {
	var req exportObjectWriteRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}
	outPath, err := sanitizeOutputPath(req.Out)
	if err != nil {
		HandleError(c, http.StatusBadRequest, "invalid output path", err)
		return
	}
	err = offlineMgr.Do(req.baseRequest, func(s *gowireshark.Session) error {
		var buf bytes.Buffer
		err := s.WriteExportObject(req.Protocol, req.PacketNum, &buf, gowireshark.Query{Filter: req.Filter})
		if err != nil {
			return err
		}
		return os.WriteFile(outPath, buf.Bytes(), 0o644)
	})
	if err != nil {
		HandleError(c, mapError(err), "write export object failed", err)
		return
	}
	Success(c, gin.H{"packetNum": req.PacketNum, "output": outPath})
}

// --- File Extraction Handler ---

func extractFiles(c *gin.Context) {
	var req extractRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}

	if req.CleanBefore {
		if err := cleanExtractDirectory(); err != nil {
			HandleError(c, http.StatusInternalServerError, "clean failed", err)
			return
		}
	}

	err := offlineMgr.Do(req.baseRequest, func(s *gowireshark.Session) error {
		objs, err := s.ExportObjects("http", gowireshark.Query{Filter: req.Filter})
		if err != nil {
			return err
		}
		Success(c, gin.H{
			"files":  objs,
			"count":  len(objs),
			"method": "exportObjects",
		})
		return nil
	})
	if err != nil {
		HandleError(c, mapError(err), "extract files failed", err)
	}
}

func cleanExtractedFiles(c *gin.Context) {
	removed, totalSize, err := cleanExtractDirectoryWithStats()
	if err != nil {
		HandleError(c, http.StatusInternalServerError, "clean failed", err)
		return
	}
	Success(c, gin.H{
		"outputDir":    extractOutputDir,
		"filesRemoved": removed,
		"bytesFreed":   totalSize,
	})
}

// --- Export Handler ---

func exportFramesToFile(c *gin.Context) {
	var req exportRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}

	if req.Format != "json" && req.Format != "csv" && req.Format != "jsonl" {
		HandleError(c, http.StatusBadRequest, "invalid format", fmt.Errorf("format must be 'json', 'csv' or 'jsonl'"))
		return
	}

	outputPath := req.OutputPath
	if outputPath == "" {
		base := filepath.Base(req.Filepath)
		base = base[:len(base)-len(filepath.Ext(base))]
		outputPath = filepath.Join(extractOutputDir, base+"."+req.Format)
	}

	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		slog.Warn("create export dir failed", "error", err)
	}

	var n int
	var writeErr error

	if req.Format == "jsonl" {
		f, fErr := os.Create(outputPath)
		if fErr != nil {
			HandleError(c, http.StatusInternalServerError, "create output failed", fErr)
			return
		}
		defer f.Close()
		n, writeErr = gowireshark.WriteFrames(req.Filepath, f, req.toOptions()...)
	} else {
		frames, err := gowireshark.Frames(req.Filepath, req.toOptions()...)
		if err != nil {
			HandleError(c, http.StatusInternalServerError, "parse frames failed", err)
			return
		}
		if req.Format == "json" {
			writeErr = writeExportJSON(outputPath, frames)
		} else {
			writeErr = writeExportCSV(outputPath, frames)
		}
		n = len(frames)
	}
	if writeErr != nil {
		HandleError(c, http.StatusInternalServerError, "export failed", writeErr)
		return
	}

	info, _ := os.Stat(outputPath)
	var fileSize int64
	if info != nil {
		fileSize = info.Size()
	}

	Success(c, gin.H{
		"sourcePcap":  req.Filepath,
		"outputPath":  outputPath,
		"format":      req.Format,
		"framesCount": n,
		"fileSize":    fileSize,
	})
}

// --- Capture to PCAP File Handler ---

func captureToFile(c *gin.Context) {
	var req captureToFileRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}
	if req.PacketCount <= 0 {
		req.PacketCount = 100
	}
	if req.PacketCount > 100000 {
		req.PacketCount = 100000
	}
	if req.Duration <= 0 {
		req.Duration = 10
	}
	if req.Duration > 300 {
		req.Duration = 300
	}
	promisc := true
	if req.Promisc != nil {
		promisc = *req.Promisc
	}

	outputPath := req.OutputPath
	if outputPath == "" {
		captureDir := filepath.Join(extractOutputDir, "captures")
		if err := os.MkdirAll(captureDir, 0o755); err != nil {
			slog.Warn("create capture dir failed", "error", err)
		}
		name := req.Interface
		if name == "" {
			name = normalizeBackend(req.Backend)
		}
		outputPath = filepath.Join(captureDir, fmt.Sprintf("capture_%s_%s.pcap",
			name, time.Now().Format("20060102_150405")))
	}
	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		HandleError(c, http.StatusInternalServerError, "create capture dir failed", err)
		return
	}

	target, stream, err := openCaptureStream(c.Request.Context(), req.captureBackendRequest, req.Interface, req.Filter, promisc, 100*time.Millisecond)
	if err != nil {
		HandleError(c, http.StatusInternalServerError, "capture failed", err)
		return
	}
	defer stream.Close()

	file, err := os.Create(outputPath)
	if err != nil {
		HandleError(c, http.StatusInternalServerError, "create output failed", err)
		return
	}
	defer file.Close()

	writer := pcapgo.NewWriter(file)
	if err := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		HandleError(c, http.StatusInternalServerError, "write pcap header failed", err)
		return
	}

	deadline := time.NewTimer(time.Duration(req.Duration) * time.Second)
	defer deadline.Stop()
	written := 0
	for written < req.PacketCount {
		select {
		case <-deadline.C:
			written = req.PacketCount
		case pkt, ok := <-stream.Packets():
			if !ok {
				written = req.PacketCount
				break
			}
			ci := gopacket.CaptureInfo{
				Timestamp:     pkt.Timestamp,
				CaptureLength: pkt.CaptureLength,
				Length:        pkt.OriginalLength,
			}
			if err := writer.WritePacket(ci, pkt.Data); err != nil {
				HandleError(c, http.StatusInternalServerError, "write packet failed", err)
				return
			}
			written++
		}
	}

	info, err := os.Stat(outputPath)
	if err != nil {
		HandleError(c, http.StatusInternalServerError, "capture completed but file not found", err)
		return
	}
	Success(c, gin.H{"backend": normalizeBackend(req.Backend), "target": target, "interface": req.Interface, "filter": req.Filter, "outputPath": outputPath, "fileSize": info.Size()})
}

// --- Protocol Statistics Handler ---

func getProtocolStats(c *gin.Context) {
	var req baseRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}
	err := offlineMgr.DoFree(func() error {
		summary, err := analysis.WalkAnalyze(req.Filepath, req.toOptions()...)
		if err != nil {
			return err
		}
		Success(c, summary)
		return nil
	})
	if err != nil {
		HandleError(c, mapError(err), "stats failed", err)
	}
}

// --- PCAP Upload Handler ---

func uploadPcap(c *gin.Context) {
	file, err := c.FormFile("file")
	if err != nil {
		HandleError(c, http.StatusBadRequest, "file required", err)
		return
	}

	// Validate file extension
	ext := strings.ToLower(filepath.Ext(file.Filename))
	if ext != ".pcap" && ext != ".pcapng" && ext != ".cap" {
		HandleError(c, http.StatusBadRequest, "invalid file type",
			fmt.Errorf("only .pcap, .pcapng, .cap files are accepted, got %s", ext))
		return
	}

	// Limit file size (default 500MB)
	maxSize := int64(500 * 1024 * 1024)
	if file.Size > maxSize {
		HandleError(c, http.StatusBadRequest, "file too large",
			fmt.Errorf("max size %dMB, got %dMB", maxSize/(1024*1024), file.Size/(1024*1024)))
		return
	}

	// Save to PCAP_BASE_DIR
	pcapBaseDir := os.Getenv("PCAP_BASE_DIR")
	if pcapBaseDir == "" {
		pcapBaseDir = "./pcaps"
	}

	// Sanitize filename
	safeName := filepath.Base(file.Filename)
	safeName = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || r == '/' || r == '\\' {
			return '_'
		}
		return r
	}, safeName)

	destPath := filepath.Join(pcapBaseDir, safeName)

	// Avoid overwriting existing files
	if _, err := os.Stat(destPath); err == nil {
		base := strings.TrimSuffix(safeName, ext)
		safeName = fmt.Sprintf("%s_%d%s", base, time.Now().UnixMilli(), ext)
		destPath = filepath.Join(pcapBaseDir, safeName)
	}

	if err := c.SaveUploadedFile(file, destPath); err != nil {
		HandleError(c, http.StatusInternalServerError, "save file failed", err)
		return
	}

	Success(c, gin.H{
		"filename": safeName,
		"filepath": destPath,
		"size":     file.Size,
	})
}

// --- Live Capture Handlers ---

type captureRequest struct {
	captureBackendRequest
	Interface   string `json:"interface"`
	Filter      string `json:"filter"`
	PacketCount int    `json:"packetCount"`
	Promisc     *bool  `json:"promisc"`
	Timeout     int    `json:"timeout"`
}

type stopCaptureRequest struct {
	captureBackendRequest
	Interface string `json:"interface"`
}

type liveSession struct {
	stream gocapture.PacketStream
	frames chan gowireshark.FrameData
	cancel context.CancelFunc
}

var liveSessions = struct {
	sync.RWMutex
	items map[string]*liveSession
}{items: make(map[string]*liveSession)}

func startCapture(c *gin.Context) {
	var req captureRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}
	if req.Timeout == 0 {
		req.Timeout = 100
	}
	promisc := true
	if req.Promisc != nil {
		promisc = *req.Promisc
	}

	target, err := captureTargetKey(req.captureBackendRequest, req.Interface)
	if err != nil {
		HandleError(c, http.StatusBadRequest, "invalid capture target", err)
		return
	}
	liveSessions.RLock()
	_, exists := liveSessions.items[target]
	liveSessions.RUnlock()
	if exists {
		HandleError(c, http.StatusConflict, "capture already running", fmt.Errorf("capture already running on %s", target))
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	_, stream, err := openCaptureStream(ctx, req.captureBackendRequest, req.Interface, req.Filter, promisc, time.Duration(req.Timeout)*time.Millisecond)
	if err != nil {
		cancel()
		HandleError(c, http.StatusInternalServerError, "failed to start capture", err)
		return
	}
	liveSessions.Lock()
	if _, exists := liveSessions.items[target]; exists {
		liveSessions.Unlock()
		cancel()
		if err := stream.Close(); err != nil {
			slog.Warn("close duplicate stream failed", "target", target, "error", err)
		}
		HandleError(c, http.StatusConflict, "capture already running", fmt.Errorf("capture already running on %s", target))
		return
	}
	session := &liveSession{stream: stream, frames: make(chan gowireshark.FrameData, 1024), cancel: cancel}
	liveSessions.items[target] = session
	liveSessions.Unlock()

	go runLiveSession(ctx, target, req.PacketCount, session)
	Success(c, gin.H{"backend": normalizeBackend(req.Backend), "target": target, "interface": req.Interface, "status": "capturing", "stream": fmt.Sprintf("/api/v1/capture/stream/%s", target)})
}

func runLiveSession(ctx context.Context, interfaceName string, packetCount int, session *liveSession) {
	defer func() {
		if err := session.stream.Close(); err != nil {
			slog.Warn("close capture stream failed", "interface", interfaceName, "error", err)
		}
		close(session.frames)
		liveSessions.Lock()
		delete(liveSessions.items, interfaceName)
		liveSessions.Unlock()
	}()

	processed := 0
	for {
		select {
		case <-ctx.Done():
			return
		case pkt, ok := <-session.stream.Packets():
			if !ok {
				return
			}
			frame, err := gowireshark.DissectPacket(gowireshark.RawPacket{
				Data:           pkt.Data,
				Timestamp:      pkt.Timestamp,
				CaptureLength:  pkt.CaptureLength,
				OriginalLength: pkt.OriginalLength,
				LinkType:       gowireshark.LinkType(pkt.LinkType),
			})
			if err != nil {
				slog.Warn("raw packet dissection failed", "interface", interfaceName, "error", err)
				continue
			}
			select {
			case session.frames <- *frame:
			default:
			}
			processed++
			if packetCount > 0 && processed >= packetCount {
				return
			}
		}
	}
}

func stopCapture(c *gin.Context) {
	var req stopCaptureRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		HandleError(c, http.StatusBadRequest, "invalid param", err)
		return
	}
	target, err := captureTargetKey(req.captureBackendRequest, req.Interface)
	if err != nil {
		HandleError(c, http.StatusBadRequest, "invalid capture target", err)
		return
	}
	liveSessions.RLock()
	session := liveSessions.items[target]
	liveSessions.RUnlock()
	if session == nil {
		HandleError(c, http.StatusNotFound, "no active capture", fmt.Errorf("no capture running on %s", target))
		return
	}
	session.cancel()
	Success(c, gin.H{"backend": normalizeBackend(req.Backend), "target": target, "interface": req.Interface, "status": "stopped"})
}

func streamCapture(c *gin.Context) {
	ifaceName := c.Param("interface")
	if ifaceName == "" {
		HandleError(c, http.StatusBadRequest, "interface name required", fmt.Errorf("empty interface"))
		return
	}
	liveSessions.RLock()
	session := liveSessions.items[ifaceName]
	liveSessions.RUnlock()
	if session == nil {
		HandleError(c, http.StatusNotFound, "no active capture", fmt.Errorf("no capture running on %s", ifaceName))
		return
	}

	c.Header("Content-Type", "application/x-ndjson")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Status(200)
	clientGone := c.Request.Context().Done()
	for {
		select {
		case frame, ok := <-session.frames:
			if !ok {
				return
			}
			data, err := sonic.Marshal(frame)
			if err != nil {
				continue
			}
			if _, err := c.Writer.Write(data); err != nil {
				return
			}
			if _, err := c.Writer.Write([]byte("\n")); err != nil {
				return
			}
			c.Writer.Flush()
		case <-clientGone:
			return
		}
	}
}

func cancelAllCaptures() {
	liveSessions.RLock()
	defer liveSessions.RUnlock()
	for target, session := range liveSessions.items {
		session.cancel()
		slog.Info("cancelled capture on shutdown", "target", target)
	}
}

// --- Helpers ---

func mapError(err error) int {
	if err == nil {
		return http.StatusOK
	}
	if errors.Is(err, gowireshark.ErrInvalidField) {
		return http.StatusNotFound
	}
	if errors.Is(err, gowireshark.ErrUnsupportedProtocol) {
		return http.StatusBadRequest
	}
	if errors.Is(err, gowireshark.ErrEmptySelection) {
		return http.StatusBadRequest
	}
	msg := err.Error()
	if strings.Contains(msg, "invalid") || strings.Contains(msg, "unsupported") || strings.Contains(msg, "index") {
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

func HandleError(c *gin.Context, httpCode int, msg string, err error) {
	slog.Error(msg, slog.Any("error", err))
	resp := StandardResponse{Code: httpCode, Msg: msg}
	if httpCode < 500 {
		resp.Error = err.Error()
	} else {
		resp.Error = "internal error"
	}
	c.JSON(httpCode, resp)
}

func validateParseMode(mode string) error {
	if mode == "" || mode == "raw" || mode == "base" || mode == "selected" {
		return nil
	}
	return fmt.Errorf("invalid parseMode: %q (must be raw, base, or selected)", mode)
}

func sanitizeOutputPath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	absBase, _ := filepath.Abs(extractOutputDir)
	if !strings.HasPrefix(abs, absBase+string(filepath.Separator)) && abs != absBase {
		return "", fmt.Errorf("output path must be under %s", absBase)
	}
	return abs, nil
}

func Success(c *gin.Context, data any) {
	c.JSON(200, StandardResponse{Code: 0, Msg: "ok", Data: data})
}

// --- Middleware ---

// authMiddleware validates Bearer token from Authorization header.
func authMiddleware(token string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.URL.Path == "/health" {
			c.Next()
			return
		}

		auth := c.GetHeader("Authorization")
		if auth == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized,
				StandardResponse{Code: 401, Msg: "missing authorization header"})
			return
		}

		const prefix = "Bearer "
		if len(auth) <= len(prefix) || auth[:len(prefix)] != prefix {
			c.AbortWithStatusJSON(http.StatusUnauthorized,
				StandardResponse{Code: 401, Msg: "invalid authorization format"})
			return
		}

		if auth[len(prefix):] != token {
			c.AbortWithStatusJSON(http.StatusForbidden,
				StandardResponse{Code: 403, Msg: "invalid token"})
			return
		}

		c.Next()
	}
}

// pathGuard restricts filepath parameters to a specific base directory.
func pathGuard(baseDir string) gin.HandlerFunc {
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		slog.Warn("pathGuard: resolve base dir failed", "dir", baseDir, "error", err)
		absBase = baseDir
	}
	return func(c *gin.Context) {
		// Skip path check for non-dissection endpoints that don't carry a "filepath" param
		if c.Request.URL.Path == "/health" ||
			strings.HasPrefix(c.Request.URL.Path, "/api/v1/capture/") ||
			strings.HasPrefix(c.Request.URL.Path, "/api/v1/upload") {
			c.Next()
			return
		}

		body, err := c.GetRawData()
		if err != nil {
			c.AbortWithStatusJSON(http.StatusBadRequest,
				StandardResponse{Code: 400, Msg: "cannot read body"})
			return
		}
		c.Request.Body = io.NopCloser(strings.NewReader(string(body)))

		var peek struct {
			Filepath string `json:"filepath"`
		}
		if sonic.Unmarshal(body, &peek) == nil && peek.Filepath != "" {
			absPath, err := filepath.Abs(peek.Filepath)
			if err != nil {
				slog.Warn("pathGuard: resolve filepath failed", "filepath", peek.Filepath, "error", err)
				c.Next()
				return
			}
			if !strings.HasPrefix(absPath, absBase+string(filepath.Separator)) && absPath != absBase {
				c.AbortWithStatusJSON(http.StatusForbidden, StandardResponse{
					Code: 403,
					Msg:  fmt.Sprintf("filepath must be under %s", absBase),
				})
				return
			}
		}

		c.Next()
	}
}

// timeoutMiddleware aborts requests that exceed the configured duration.
func timeoutMiddleware(timeout time.Duration) gin.HandlerFunc {
	return func(c *gin.Context) {
		// Skip timeout for streaming endpoints
		if strings.HasPrefix(c.Request.URL.Path, "/api/v1/capture/stream/") {
			c.Next()
			return
		}

		ctx, cancel := context.WithTimeout(c.Request.Context(), timeout)
		defer cancel()
		c.Request = c.Request.WithContext(ctx)
		c.Next()
	}
}

// maxBodySize limits request body size to prevent memory exhaustion.
func maxBodySize(limit int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
		c.Next()
	}
}

// rateLimit applies a simple token bucket per-IP rate limiter.
func rateLimit(maxRPS float64, burst int) gin.HandlerFunc {
	type client struct {
		tokens   float64
		lastSeen time.Time
	}
	clients := make(map[string]*client)
	var mu sync.Mutex

	go func() {
		for range time.NewTicker(time.Second).C {
			mu.Lock()
			for _, c := range clients {
				c.tokens += maxRPS
				if c.tokens > float64(burst) {
					c.tokens = float64(burst)
				}
			}
			mu.Unlock()
		}
	}()

	return func(c *gin.Context) {
		ip := c.ClientIP()
		mu.Lock()
		cli, exists := clients[ip]
		if !exists {
			cli = &client{tokens: float64(burst), lastSeen: time.Now()}
			clients[ip] = cli
		}
		cli.lastSeen = time.Now()
		if cli.tokens < 1 {
			mu.Unlock()
			c.AbortWithStatusJSON(http.StatusTooManyRequests,
				StandardResponse{Code: 429, Msg: "rate limit exceeded"})
			return
		}
		cli.tokens--
		mu.Unlock()
		c.Next()
	}
}

// --- File Utility Functions ---

func cleanExtractDirectory() error {
	if extractOutputDir == "" {
		return fmt.Errorf("extract file dir not configured")
	}
	entries, err := os.ReadDir(extractOutputDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, entry := range entries {
		os.RemoveAll(filepath.Join(extractOutputDir, entry.Name()))
	}
	return nil
}

func cleanExtractDirectoryWithStats() (int, int64, error) {
	if extractOutputDir == "" {
		return 0, 0, fmt.Errorf("extract file dir not configured")
	}
	entries, err := os.ReadDir(extractOutputDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, 0, nil
		}
		return 0, 0, err
	}
	var removed int
	var totalSize int64
	for _, entry := range entries {
		path := filepath.Join(extractOutputDir, entry.Name())
		if info, err := entry.Info(); err == nil {
			totalSize += info.Size()
		}
		os.RemoveAll(path)
		removed++
	}
	return removed, totalSize, nil
}

func writeExportJSON(path string, frames []*gowireshark.FrameData) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := sonic.MarshalIndent(frames, "", "  ")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return err
}

func writeExportCSV(path string, frames []*gowireshark.FrameData) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.WriteString("No.,Time,Source,Destination,Protocol,Length,Info\n"); err != nil {
		return err
	}
	for _, frame := range frames {
		no, ts, src, dst, proto, length, info := 0, "", "", "", "", 0, ""
		if frame.BaseLayers.Frame != nil {
			no = frame.BaseLayers.Frame.Number
			length = frame.BaseLayers.Frame.Len
			ts = frame.BaseLayers.Frame.TimeRelative
		}
		if frame.BaseLayers.WSCol != nil {
			proto = frame.BaseLayers.WSCol.Protocol
			info = frame.BaseLayers.WSCol.Info
			if frame.BaseLayers.IP == nil {
				src = frame.BaseLayers.WSCol.DefSrc
				dst = frame.BaseLayers.WSCol.DefDst
			}
		}
		if frame.BaseLayers.IP != nil {
			src = frame.BaseLayers.IP.Src
			dst = frame.BaseLayers.IP.Dst
		}
		// Escape CSV fields with commas/quotes
		line := fmt.Sprintf("%d,%s,%s,%s,%s,%d,%s\n",
			no, csvEscapeField(ts), csvEscapeField(src), csvEscapeField(dst),
			csvEscapeField(proto), length, csvEscapeField(info))
		if _, err := f.WriteString(line); err != nil {
			return err
		}
	}
	return nil
}

func csvEscapeField(s string) string {
	if strings.ContainsAny(s, ",\"\n\r") {
		return "\"" + strings.ReplaceAll(s, "\"", "\"\"") + "\""
	}
	return s
}
