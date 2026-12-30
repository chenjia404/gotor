// Package control - Event notification system
package control

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// EventType represents the type of event
type EventType string

const (
	// EventCirc indicates circuit status changes
	EventCirc EventType = "CIRC"
	// EventStream indicates stream status changes
	EventStream EventType = "STREAM"
	// EventBW indicates bandwidth usage updates
	EventBW EventType = "BW"
	// EventORConn indicates OR connection status changes
	EventORConn EventType = "ORCONN"
	// EventNewDesc indicates new descriptor availability
	EventNewDesc EventType = "NEWDESC"
	// EventGuard indicates guard status changes
	EventGuard EventType = "GUARD"
	// EventNS indicates network status changes
	EventNS EventType = "NS"
	// EventAddrMap indicates address mapping changes
	EventAddrMap EventType = "ADDRMAP"
	// EventStatusClient indicates client status messages
	EventStatusClient EventType = "STATUS_CLIENT"
	// EventHSDesc 表示洋葱服务描述符的上传状态。
	EventHSDesc EventType = "HS_DESC"
	// EventConfChanged 只报告提交成功且实际生效的变化。
	EventConfChanged EventType = "CONF_CHANGED"
	// EventNotice indicates NOTICE severity log/status lines
	EventNotice EventType = "NOTICE"
)

// Event represents a control protocol event
type Event interface {
	Type() EventType
	Format() string
}

// CircuitEvent represents a circuit status change event
// Format: 650 CIRC <CircuitID> <Status> [<Path>] [BUILD_FLAGS=<Flags>] [PURPOSE=<Purpose>] [HS_STATE=<State>] [REND_QUERY=<Query>] [TIME_CREATED=<Time>]
type CircuitEvent struct {
	CircuitID   uint32
	Status      string // LAUNCHED, BUILT, EXTENDED, FAILED, CLOSED
	Path        string // $fingerprint1~nickname1,$fingerprint2~nickname2,...
	BuildFlags  string
	Purpose     string
	TimeCreated time.Time
	Reason      string
}

// Type returns the event type
func (e *CircuitEvent) Type() EventType {
	return EventCirc
}

// Format formats the event for transmission
func (e *CircuitEvent) Format() string {
	line := "650 CIRC " + FormatCircuitStatusLine(e.CircuitID, e.Status, e.Path, e.BuildFlags, e.Purpose, e.TimeCreated)
	if e.Reason != "" {
		line += " REASON=" + e.Reason
	}
	return line
}

// LongName 是 control-spec VERBOSE_NAMES：`$` + 40 hex [`~` nickname]。
func LongName(fingerprint, nickname string) string {
	fp := strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(fingerprint), "$"))
	if len(fp) != 40 {
		return ""
	}
	for _, c := range fp {
		if (c < '0' || c > '9') && (c < 'A' || c > 'F') {
			return ""
		}
	}
	if nickname != "" {
		return "$" + fp + "~" + nickname
	}
	return "$" + fp
}

// FormatCircuitStatusLine 是 GETINFO circuit-status 的一行，等于 CIRC 事件去掉 "650 CIRC "。
func FormatCircuitStatusLine(id uint32, status, path, buildFlags, purpose string, created time.Time) string {
	parts := []string{fmt.Sprintf("%d", id), status}
	if path != "" {
		parts = append(parts, path)
	}
	if buildFlags != "" {
		parts = append(parts, "BUILD_FLAGS="+buildFlags)
	}
	if purpose != "" {
		parts = append(parts, "PURPOSE="+purpose)
	}
	if !created.IsZero() {
		u := created.UTC()
		parts = append(parts, fmt.Sprintf("TIME_CREATED=%s.%06d", u.Format("2006-01-02T15:04:05"), u.Nanosecond()/1000))
	}
	return strings.Join(parts, " ")
}

// FormatStreamStatusLine 是 GETINFO stream-status 的一行，等于 STREAM 事件去掉 "650 STREAM "。
func FormatStreamStatusLine(streamID uint32, status string, circID uint32, target, purpose, reason string) string {
	if status == "" {
		status = "NEW"
	}
	if target == "" {
		target = "0.0.0.0:0"
	}
	parts := []string{fmt.Sprintf("%d %s %d %s", streamID, status, circID, target)}
	if reason != "" {
		parts = append(parts, "REASON="+reason)
	}
	if purpose != "" {
		parts = append(parts, "PURPOSE="+purpose)
	}
	return strings.Join(parts, " ")
}

// StreamEvent represents a stream status change event
// Format: 650 STREAM <StreamID> <Status> <CircuitID> <Target>
type StreamEvent struct {
	StreamID  uint32
	Status    string // NEW, NEWRESOLVE, REMAP, SENTCONNECT, SENTRESOLVE, SUCCEEDED, FAILED, CLOSED, DETACHED
	CircuitID uint32
	Target    string // host:port
	Reason    string // Optional reason for FAILED/CLOSED
}

// Type returns the event type
func (e *StreamEvent) Type() EventType {
	return EventStream
}

// Format formats the event for transmission
func (e *StreamEvent) Format() string {
	parts := []string{
		fmt.Sprintf("650 STREAM %d %s %d %s", e.StreamID, e.Status, e.CircuitID, e.Target),
	}

	if e.Reason != "" {
		parts = append(parts, fmt.Sprintf("REASON=%s", e.Reason))
	}

	return strings.Join(parts, " ")
}

// BWEvent represents a bandwidth usage event
// Format: 650 BW <BytesRead> <BytesWritten>
type BWEvent struct {
	BytesRead    uint64
	BytesWritten uint64
}

// Type returns the event type
func (e *BWEvent) Type() EventType {
	return EventBW
}

// Format formats the event for transmission
func (e *BWEvent) Format() string {
	return fmt.Sprintf("650 BW %d %d", e.BytesRead, e.BytesWritten)
}

// ORConnEvent represents an OR connection status change event
// Format: 650 ORCONN <Target> <Status> [REASON=<Reason>] [NCIRCS=<NumCircuits>] [ID=<ID>]
type ORConnEvent struct {
	Target   string // address:port
	Status   string // NEW, LAUNCHED, CONNECTED, FAILED, CLOSED
	Reason   string // Optional reason
	NumCircs int    // Number of circuits on this connection
	ID       uint64 // Connection ID
}

// Type returns the event type
func (e *ORConnEvent) Type() EventType {
	return EventORConn
}

// Format formats the event for transmission
func (e *ORConnEvent) Format() string {
	parts := []string{
		fmt.Sprintf("650 ORCONN %s %s", e.Target, e.Status),
	}

	if e.Reason != "" {
		parts = append(parts, fmt.Sprintf("REASON=%s", e.Reason))
	}

	if e.NumCircs > 0 {
		parts = append(parts, fmt.Sprintf("NCIRCS=%d", e.NumCircs))
	}

	if e.ID > 0 {
		parts = append(parts, fmt.Sprintf("ID=%d", e.ID))
	}

	return strings.Join(parts, " ")
}

// NewDescEvent represents a new descriptor availability event
// Format: 650 NEWDESC <ServerID> [<ServerID>...]
// ServerID is the long name (nickname or $fingerprint) of the relay
type NewDescEvent struct {
	Descriptors []string // List of server IDs (fingerprints or nicknames)
}

// Type returns the event type
func (e *NewDescEvent) Type() EventType {
	return EventNewDesc
}

// Format formats the event for transmission
func (e *NewDescEvent) Format() string {
	if len(e.Descriptors) == 0 {
		return "650 NEWDESC"
	}
	return fmt.Sprintf("650 NEWDESC %s", strings.Join(e.Descriptors, " "))
}

// GuardEvent represents a guard status change event
// Format: 650 GUARD <Type> <Name> <Status>
// Type: ENTRY (for guard nodes)
// Status: NEW, UP, DOWN, BAD, GOOD, DROPPED
type GuardEvent struct {
	GuardType string // ENTRY
	Name      string // $fingerprint~nickname or just nickname
	Status    string // NEW, UP, DOWN, BAD, GOOD, DROPPED
}

// Type returns the event type
func (e *GuardEvent) Type() EventType {
	return EventGuard
}

// Format formats the event for transmission
func (e *GuardEvent) Format() string {
	return fmt.Sprintf("650 GUARD %s %s %s", e.GuardType, e.Name, e.Status)
}

// NSEvent represents a network status change event
// Format: 650 NS <LongName> <Fingerprint> <Published> <IP> <ORPort> <DirPort> <Flags>
// This is a simplified version - the full NS event is quite complex
type NSEvent struct {
	LongName    string   // Nickname or $fingerprint~nickname
	Fingerprint string   // Relay fingerprint
	Published   string   // Publication time (ISO 8601)
	IP          string   // IP address
	ORPort      int      // OR port
	DirPort     int      // Directory port
	Flags       []string // Relay flags (Fast, Guard, Exit, etc.)
}

// Type returns the event type
func (e *NSEvent) Type() EventType {
	return EventNS
}

// Format formats the event for transmission
func (e *NSEvent) Format() string {
	result := fmt.Sprintf("650 NS %s %s %s %s %d %d",
		e.LongName, e.Fingerprint, e.Published, e.IP, e.ORPort, e.DirPort)

	if len(e.Flags) > 0 {
		result += " " + strings.Join(e.Flags, " ")
	}

	return result
}

// AddrMapEvent represents an address map change (control-spec ADDRMAP).
// Format: 650 ADDRMAP <Address> <NewAddress> <Expiry> [ERROR=<error>] [EXPIRES=<iso>]
type AddrMapEvent struct {
	Address    string
	NewAddress string
	Expiry     string // NEVER or ISO time
	Error      string
}

func (e *AddrMapEvent) Type() EventType { return EventAddrMap }

func (e *AddrMapEvent) Format() string {
	parts := []string{fmt.Sprintf("650 ADDRMAP %s %s %s", e.Address, e.NewAddress, e.Expiry)}
	if e.Error != "" {
		parts = append(parts, "ERROR="+e.Error)
	}
	return strings.Join(parts, " ")
}

// StatusClientEvent represents STATUS_CLIENT (control-spec).
// Format: 650 STATUS_CLIENT <Severity> <Action> [<Arguments>]
type StatusClientEvent struct {
	Severity  string // NOTICE / WARN / ERR
	Action    string // e.g. CIRCUIT_ESTABLISHED, BOOTSTRAP
	Arguments string // key=value pairs
}

func (e *StatusClientEvent) Type() EventType { return EventStatusClient }

func (e *StatusClientEvent) Format() string {
	line := fmt.Sprintf("650 STATUS_CLIENT %s %s", e.Severity, e.Action)
	if e.Arguments != "" {
		line += " " + e.Arguments
	}
	return line
}

// NoticeEvent is a simplified NOTICE log line for controllers.
// Format: 650 NOTICE <Message>
type NoticeEvent struct {
	Message string
}

func (e *NoticeEvent) Type() EventType { return EventNotice }

func (e *NoticeEvent) Format() string {
	return fmt.Sprintf("650 NOTICE %s", e.Message)
}

// KnownEventTypes 返回 SETEVENTS 可识别的事件名列表。
func KnownEventTypes() []EventType {
	return []EventType{
		EventCirc, EventStream, EventBW, EventORConn,
		EventNewDesc, EventGuard, EventNS,
		EventAddrMap, EventStatusClient, EventNotice, EventHSDesc, EventConfChanged,
	}
}

// EventDispatcher manages event subscriptions and dispatching
type EventDispatcher struct {
	mu          sync.RWMutex
	subscribers map[*connection]map[EventType]bool
}

// NewEventDispatcher creates a new event dispatcher
func NewEventDispatcher() *EventDispatcher {
	return &EventDispatcher{
		subscribers: make(map[*connection]map[EventType]bool),
	}
}

// Subscribe subscribes a connection to specific event types
func (d *EventDispatcher) Subscribe(conn *connection, events []EventType) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.subscribers[conn] == nil {
		d.subscribers[conn] = make(map[EventType]bool)
	}

	// Clear existing subscriptions for this connection
	d.subscribers[conn] = make(map[EventType]bool)

	// Add new subscriptions
	for _, event := range events {
		d.subscribers[conn][event] = true
	}
}

// Unsubscribe removes all subscriptions for a connection
func (d *EventDispatcher) Unsubscribe(conn *connection) {
	d.mu.Lock()
	defer d.mu.Unlock()

	delete(d.subscribers, conn)
}

// Dispatch sends an event to all subscribed connections
func (d *EventDispatcher) Dispatch(event Event) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	eventType := event.Type()
	formatted := event.Format()

	for conn, subscriptions := range d.subscribers {
		if subscriptions[eventType] {
			// 生命周期和配置事件按产生顺序送达，慢订阅者不能阻塞写入或静默丢失变更。
			if (eventType == EventHSDesc || eventType == EventConfChanged || eventType == EventStream || eventType == EventCirc) && conn.orderedEvents != nil {
				select {
				case conn.orderedEvents <- formatted:
				default:
					_ = conn.conn.Close()
				}
				continue
			}
			// Send event asynchronously to avoid blocking
			go func(c *connection, msg string) {
				c.mu.Lock()
				defer c.mu.Unlock()

				// Check if connection is still valid
				if c.conn != nil {
					if _, err := c.writer.WriteString(msg + "\r\n"); err != nil {
						return
					}
					if err := c.writer.Flush(); err != nil {
						return
					}
				}
			}(conn, formatted)
		}
	}
}

// GetSubscriberCount returns the number of subscribers for an event type
func (d *EventDispatcher) GetSubscriberCount(eventType EventType) int {
	d.mu.RLock()
	defer d.mu.RUnlock()

	count := 0
	for _, subscriptions := range d.subscribers {
		if subscriptions[eventType] {
			count++
		}
	}
	return count
}
