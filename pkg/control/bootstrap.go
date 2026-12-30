package control

import (
	"fmt"
	"strings"
)

// 启动阶段只反映已经进入的真实流程。GETINFO 与 STATUS_CLIENT 使用同一份状态。
func (s *Server) bootstrapStatus() string {
	if status := s.bootstrap.Load(); status != nil {
		return strings.TrimPrefix(status.Format(), "650 STATUS_CLIENT ")
	}
	return "NOTICE BOOTSTRAP PROGRESS=0 TAG=starting SUMMARY=\"Starting\""
}

func (s *Server) reportBootstrap(severity string, progress int, tag, summary, extra string) {
	event := &StatusClientEvent{
		Severity: severity, Action: "BOOTSTRAP",
		Arguments: fmt.Sprintf("PROGRESS=%d TAG=%s SUMMARY=%q%s", progress, tag, summary, extra),
	}
	s.bootstrap.Store(event)
	s.dispatcher.Dispatch(event)
}

func (s *Server) ResetBootstrap() {
	s.bootstrap.Store(nil)
}

func (s *Server) BootstrapRequesting() {
	s.reportBootstrap("NOTICE", 20, "requesting_status", "Asking for networkstatus consensus", "")
}

func (s *Server) BootstrapRetry() {
	s.reportBootstrap("WARN", 20, "requesting_status", "Asking for networkstatus consensus", " WARNING=\"Consensus unavailable\" REASON=MISC RECOMMENDATION=ignore")
}

func (s *Server) BootstrapDirectoryReady() {
	s.reportBootstrap("NOTICE", 75, "enough_dirinfo", "Loaded enough directory info to build circuits", "")
}

func (s *Server) BootstrapFailed() {
	s.reportBootstrap("ERR", 75, "enough_dirinfo", "Loaded enough directory info to build circuits", " WARNING=\"Client startup failed\" REASON=MISC RECOMMENDATION=warn")
}

func (s *Server) BootstrapDone() {
	s.reportBootstrap("NOTICE", 100, "done", "Done", "")
	s.dispatcher.Dispatch(&StatusClientEvent{Severity: "NOTICE", Action: "CIRCUIT_ESTABLISHED"})
}
