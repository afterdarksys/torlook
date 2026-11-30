package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/afterdarksys/torlook/internal/analyze"
	"github.com/afterdarksys/torlook/internal/api"
	"github.com/afterdarksys/torlook/internal/tor"
)

func (s *Server) open(c *gin.Context) (*tor.Controller, bool) {
	ctrl := tor.New(s.tor)
	if err := ctrl.Connect(); err != nil {
		c.JSON(http.StatusServiceUnavailable, api.ErrorResponse{Error: "tor control: " + err.Error()})
		return nil, false
	}
	return ctrl, true
}

func (s *Server) healthCheck(c *gin.Context) {
	health := api.HealthResponse{Status: "ok"}
	ctrl := tor.New(s.tor)
	if err := ctrl.Connect(); err == nil {
		health.TorConn = true
		if version, err := ctrl.GetVersion(); err == nil {
			health.Version = version
		}
		ctrl.Close()
	}
	c.JSON(http.StatusOK, health)
}

func (s *Server) getCircuits(c *gin.Context) {
	ctrl, ok := s.open(c)
	if !ok {
		return
	}
	defer ctrl.Close()
	circuits, err := ctrl.GetCircuits()
	if err != nil {
		c.JSON(http.StatusBadGateway, api.CircuitsResponse{Error: err.Error()})
		return
	}
	analyze.AnnotateExits(ctrl, circuits)
	now := time.Now()
	dtos := make([]api.CircuitDTO, 0, len(circuits))
	for _, circuit := range circuits {
		hops := make([]api.HopDTO, 0, len(circuit.Hops))
		for _, hop := range circuit.Hops {
			hops = append(hops, api.HopDTO{Fingerprint: hop.Fingerprint, Nickname: hop.Nickname})
		}
		var notes []string
		for _, n := range analyze.CircuitNotes(circuit, now) {
			notes = append(notes, n.Severity+": "+n.Detail)
		}
		dto := api.CircuitDTO{
			ID: circuit.ID, Status: circuit.Status, Purpose: circuit.Purpose,
			TimeCreated: circuit.TimeCreated, Reason: circuit.Reason,
			RemoteReason: circuit.RemoteReason, ConfluxID: circuit.ConfluxID,
			Hops: hops, Notes: notes,
		}
		if circuit.Exit != nil {
			dto.ExitNickname = circuit.Exit.Nickname
			dto.ExitConsensus = circuit.Exit.Consensus
		}
		dtos = append(dtos, dto)
	}
	c.JSON(http.StatusOK, api.CircuitsResponse{Success: true, Circuits: dtos})
}

func (s *Server) getStreams(c *gin.Context) {
	ctrl, ok := s.open(c)
	if !ok {
		return
	}
	defer ctrl.Close()
	streams, err := ctrl.GetStreams()
	if err != nil {
		c.JSON(http.StatusBadGateway, api.StreamsResponse{Error: err.Error()})
		return
	}
	dtos := make([]api.StreamDTO, 0, len(streams))
	for _, stream := range streams {
		var notes []string
		for _, n := range analyze.StreamNotes(stream) {
			notes = append(notes, n.Severity+": "+n.Detail)
		}
		dtos = append(dtos, api.StreamDTO{
			ID: stream.ID, Status: stream.Status, CircuitID: stream.CircuitID,
			Target: stream.Target, TargetPort: stream.TargetPort, Purpose: stream.Purpose,
			SourceAddr: stream.SourceAddr, Reason: stream.Reason, RemoteReason: stream.RemoteReason,
			ISOFields: stream.ISOFields, SessionGroup: stream.SessionGroup,
			NymEpoch: stream.NymEpoch, ClientProtocol: stream.ClientProtocol,
			SocksUser: stream.SocksUser, Notes: notes,
		})
	}
	c.JSON(http.StatusOK, api.StreamsResponse{Success: true, Streams: dtos})
}

func (s *Server) getGuards(c *gin.Context) {
	ctrl, ok := s.open(c)
	if !ok {
		return
	}
	defer ctrl.Close()
	snap, err := analyze.Collect(ctrl)
	if err != nil {
		c.JSON(http.StatusBadGateway, api.GuardsResponse{Error: err.Error()})
		return
	}
	dtos := make([]api.GuardDTO, 0, len(snap.Guards))
	for _, g := range snap.Guards {
		dtos = append(dtos, api.GuardDTO{
			Fingerprint: g.Fingerprint, Nickname: g.Nickname, Address: g.Address,
			ORPort: g.ORPort, Flags: g.Flags, Consensus: g.Consensus, Status: g.Status,
		})
	}
	c.JSON(http.StatusOK, api.GuardsResponse{Success: true, Guards: dtos})
}

func (s *Server) getStatus(c *gin.Context) {
	ctrl, ok := s.open(c)
	if !ok {
		return
	}
	defer ctrl.Close()
	started := time.Now()
	version, err := ctrl.GetVersion()
	rtt := time.Since(started).Milliseconds()
	if err != nil {
		c.JSON(http.StatusBadGateway, api.ErrorResponse{Error: err.Error()})
		return
	}
	progress, tag, summary, err := ctrl.Bootstrap()
	if err != nil {
		c.JSON(http.StatusBadGateway, api.ErrorResponse{Error: err.Error()})
		return
	}
	read, written, uptime, dormant, _ := ctrl.Traffic()
	c.JSON(http.StatusOK, gin.H{
		"success": true, "version": version, "auth": ctrl.AuthMethod(),
		"bootstrap": progress, "tag": tag, "summary": summary,
		"read": read, "written": written, "uptime": uptime, "dormant": dormant,
		"control_rtt_ms": rtt,
	})
}

func (s *Server) getVersion(c *gin.Context) {
	ctrl, ok := s.open(c)
	if !ok {
		return
	}
	defer ctrl.Close()
	version, err := ctrl.GetVersion()
	if err != nil {
		c.JSON(http.StatusBadGateway, api.ErrorResponse{Error: err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "version": version})
}

func (s *Server) analyze(c *gin.Context) {
	ctrl, ok := s.open(c)
	if !ok {
		return
	}
	defer ctrl.Close()
	snap, err := analyze.Collect(ctrl)
	if err != nil {
		c.JSON(http.StatusBadGateway, api.ErrorResponse{Error: err.Error()})
		return
	}
	rep := analyze.Inspect(snap, time.Now())
	c.JSON(http.StatusOK, struct {
		Success bool `json:"success"`
		analyze.Report
	}{Success: true, Report: rep})
}

func (s *Server) search(c *gin.Context) {
	q := strings.TrimSpace(c.Query("q"))
	if q == "" {
		c.JSON(http.StatusBadRequest, api.ErrorResponse{Error: "missing q"})
		return
	}
	ctrl, ok := s.open(c)
	if !ok {
		return
	}
	defer ctrl.Close()
	relay, err := ctrl.SearchRelay(q)
	if err != nil {
		c.JSON(http.StatusBadGateway, api.ErrorResponse{Error: err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true, "nickname": relay.Nickname, "fingerprint": relay.Fingerprint,
		"address": relay.Address, "orport": relay.ORPort, "dirport": relay.DirPort,
		"flags": relay.Flags, "published": relay.Published, "bandwidth": relay.Bandwidth,
		"raw": relay.Raw,
	})
}

func (s *Server) bootstrap(c *gin.Context) {
	ctrl, ok := s.open(c)
	if !ok {
		return
	}
	defer ctrl.Close()
	progress, tag, summary, err := ctrl.Bootstrap()
	if err != nil {
		c.JSON(http.StatusBadGateway, api.ErrorResponse{Error: err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "progress": progress, "tag": tag, "summary": summary})
}

func (s *Server) listeners(c *gin.Context) {
	ctrl, ok := s.open(c)
	if !ok {
		return
	}
	defer ctrl.Close()
	groups, err := ctrl.Listeners()
	if err != nil {
		c.JSON(http.StatusBadGateway, api.ErrorResponse{Error: err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "listeners": groups})
}

func (s *Server) orconns(c *gin.Context) {
	ctrl, ok := s.open(c)
	if !ok {
		return
	}
	defer ctrl.Close()
	conns, err := ctrl.ORConns()
	if err != nil {
		c.JSON(http.StatusBadGateway, api.ErrorResponse{Error: err.Error()})
		return
	}
	if conns == nil {
		conns = []tor.ORConn{}
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "orconns": conns})
}

func (s *Server) traffic(c *gin.Context) {
	ctrl, ok := s.open(c)
	if !ok {
		return
	}
	defer ctrl.Close()
	read, written, uptime, dormant, err := ctrl.Traffic()
	if err != nil {
		c.JSON(http.StatusBadGateway, api.ErrorResponse{Error: err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true, "read": read, "written": written, "uptime": uptime, "dormant": dormant,
	})
}

func (s *Server) mappings(c *gin.Context) {
	ctrl, ok := s.open(c)
	if !ok {
		return
	}
	defer ctrl.Close()
	lines, err := ctrl.Mappings()
	if err != nil {
		c.JSON(http.StatusBadGateway, api.ErrorResponse{Error: err.Error()})
		return
	}
	if lines == nil {
		lines = []string{}
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "mappings": lines})
}

func (s *Server) getConfig(c *gin.Context) {
	keys, err := configKeys(c.Query("keys"))
	if err != nil {
		c.JSON(http.StatusBadRequest, api.ErrorResponse{Error: err.Error()})
		return
	}
	ctrl, ok := s.open(c)
	if !ok {
		return
	}
	defer ctrl.Close()
	values := map[string]string{}
	errors := map[string]string{}
	for _, key := range keys {
		val, err := ctrl.Conf(key)
		if err != nil {
			errors[key] = err.Error()
			continue
		}
		values[key] = val
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "values": values, "errors": errors})
}

func (s *Server) getInfo(c *gin.Context) {
	key := strings.TrimSpace(c.Query("key"))
	if !tor.InfoAllowed(key) {
		c.JSON(http.StatusBadRequest, api.ErrorResponse{Error: fmt.Sprintf("refusing info key %q", key)})
		return
	}
	ctrl, ok := s.open(c)
	if !ok {
		return
	}
	defer ctrl.Close()
	val, err := ctrl.Info(key)
	if err != nil {
		c.JSON(http.StatusBadGateway, api.ErrorResponse{Error: err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "key": key, "value": val})
}

func (s *Server) events(c *gin.Context) {
	seconds, _ := strconv.Atoi(c.DefaultQuery("seconds", "5"))
	if seconds < 1 {
		seconds = 1
	}
	if seconds > 60 {
		seconds = 60
	}
	types := splitCSV(c.DefaultQuery("types", "NOTICE,WARN,ERR"))
	ctrl, ok := s.open(c)
	if !ok {
		return
	}
	defer ctrl.Close()
	lines, err := ctrl.ReadEvents(types, time.Duration(seconds)*time.Second)
	if err != nil {
		c.JSON(http.StatusBadRequest, api.ErrorResponse{Error: err.Error()})
		return
	}
	if lines == nil {
		lines = []string{}
	}
	shown := make([]string, len(lines))
	records := make([]tor.EventRecord, len(lines))
	for i, line := range lines {
		shown[i] = tor.RedactLine(line)
		records[i] = tor.ParseEvent(line)
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "lines": shown, "records": records})
}

func (s *Server) capabilities(c *gin.Context) {
	ctrl, ok := s.open(c)
	if !ok {
		return
	}
	defer ctrl.Close()
	info, events, config, err := ctrl.Names()
	if err != nil {
		c.JSON(http.StatusBadGateway, api.ErrorResponse{Error: err.Error()})
		return
	}
	if info == nil {
		info = []string{}
	}
	if events == nil {
		events = []string{}
	}
	if config == nil {
		config = []string{}
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "info": info, "events": events, "config": config})
}

func (s *Server) reload(c *gin.Context) {
	s.sendSignal(c, "RELOAD")
}

func (s *Server) rotate(c *gin.Context) {
	s.sendSignal(c, "NEWNYM")
}

func (s *Server) signal(c *gin.Context) {
	name := c.Query("name")
	if name == "" {
		var body struct {
			Name string `json:"name"`
		}
		_ = c.ShouldBindJSON(&body)
		name = body.Name
	}
	if !tor.SignalAllowed(name) {
		c.JSON(http.StatusBadRequest, api.ErrorResponse{Error: fmt.Sprintf("refusing signal %q", name)})
		return
	}
	s.sendSignal(c, name)
}

func (s *Server) sendSignal(c *gin.Context, name string) {
	ctrl, ok := s.open(c)
	if !ok {
		return
	}
	defer ctrl.Close()
	if err := ctrl.Signal(name); err != nil {
		c.JSON(http.StatusBadGateway, api.ErrorResponse{Error: err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "signal": strings.ToUpper(name)})
}

func (s *Server) closeCircuit(c *gin.Context) {
	id := c.Param("id")
	if !tor.ValidCircuitID(id) {
		c.JSON(http.StatusBadRequest, api.ErrorResponse{Error: "invalid circuit id"})
		return
	}
	ctrl, ok := s.open(c)
	if !ok {
		return
	}
	defer ctrl.Close()
	if err := ctrl.CloseCircuit(id); err != nil {
		c.JSON(http.StatusBadGateway, api.ErrorResponse{Error: err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "id": id})
}

func configKeys(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return tor.StandardConf, nil
	}
	keys := splitCSV(raw)
	if len(keys) == 0 {
		return nil, fmt.Errorf("no config keys")
	}
	for _, key := range keys {
		if !tor.ConfAllowed(key) {
			return nil, fmt.Errorf("refusing config key %q", key)
		}
	}
	return keys, nil
}

func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}
