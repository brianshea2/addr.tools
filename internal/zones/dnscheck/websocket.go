package dnscheck

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/brianshea2/addr.tools/internal/dnsutil"
	"github.com/gorilla/websocket"
	"github.com/miekg/dns"
)

const (
	// if buffer is full, additional dns requests will not be sent to the watcher
	WebsocketWatcherBufferLength = 500
	WebsocketWatcherMaxLife      = 2 * time.Minute
	WebsocketCloseWait           = time.Second
	WebsocketWriteWait           = time.Second
)

type WebsocketWatcherMessage struct {
	req     *dns.Msg
	proto   dnsutil.Proto
	raddr   net.Addr
	cstate  *tls.ConnectionState
	wsProto string
	time    uint32
}

func (msg *WebsocketWatcherMessage) MarshalJSON() ([]byte, error) {
	var r struct {
		Time                  uint32 `json:"time"`
		Proto                 string `json:"proto"`
		RemoteIp              string `json:"remoteIp"`
		RemotePort            int    `json:"remotePort"`
		QueryName             string `json:"qname"`
		QueryType             string `json:"qtype"`
		MsgText               string `json:"msgText,omitempty"`
		IsEdns0               bool   `json:"isEdns0,omitempty"`
		UDPSize               uint16 `json:"udpSize,omitempty"`
		ClientSubnet          string `json:"clientSubnet,omitempty"`
		TLSVersion            string `json:"tlsVersion,omitempty"`
		TLSCipherSuite        string `json:"tlsCipherSuite,omitempty"`
		TLSNamedGroup         string `json:"tlsNamedGroup,omitempty"`
		TLSServerName         string `json:"tlsServerName,omitempty"`
		TLSNegotiatedProtocol string `json:"tlsNegotiatedProtocol,omitempty"`
		TLSDidResume          bool   `json:"tlsDidResume,omitempty"`
		QUICVersion           string `json:"quicVersion,omitempty"`
		Used0RTT              bool   `json:"used0RTT,omitempty"`
	}
	r.Time = msg.time
	r.Proto = msg.proto.String()
	switch a := msg.raddr.(type) {
	case *net.UDPAddr:
		r.RemoteIp = a.IP.String()
		r.RemotePort = a.Port
	case *net.TCPAddr:
		r.RemoteIp = a.IP.String()
		r.RemotePort = a.Port
	}
	r.QueryName = msg.req.Question[0].Name
	r.QueryType = dns.Type(msg.req.Question[0].Qtype).String()
	if msg.wsProto == "full" {
		r.MsgText = msg.req.String()
	}
	if opt := msg.req.IsEdns0(); opt != nil {
		r.IsEdns0 = true
		r.UDPSize = opt.UDPSize()
		for _, o := range opt.Option {
			if o.Option() == dns.EDNS0SUBNET {
				subnet := o.(*dns.EDNS0_SUBNET)
				r.ClientSubnet = fmt.Sprintf("%s/%d", subnet.Address, subnet.SourceNetmask)
				break
			}
		}
	}
	if msg.cstate != nil {
		r.TLSVersion = tls.VersionName(msg.cstate.Version)
		r.TLSCipherSuite = tls.CipherSuiteName(msg.cstate.CipherSuite)
		r.TLSServerName = msg.cstate.ServerName
		r.TLSNegotiatedProtocol = msg.cstate.NegotiatedProtocol
		r.TLSDidResume = msg.cstate.DidResume
		if msg.cstate.CurveID != 0 {
			r.TLSNamedGroup = msg.cstate.CurveID.String()
		}
		if msg.proto == dnsutil.QUIC {
			// hack: QUIC version stored in TLSUnique by QUICStreamListener
			r.QUICVersion = string(msg.cstate.TLSUnique)
			// hack: Used0RTT stored in NegotiatedProtocolIsMutual by QUICStreamListener
			r.Used0RTT = msg.cstate.NegotiatedProtocolIsMutual
		}
	}
	return json.Marshal(r)
}

type WebsocketWatcher struct {
	conn *websocket.Conn
	ch   chan *WebsocketWatcherMessage
}

func NewWebsocketWatcher(conn *websocket.Conn) *WebsocketWatcher {
	return &WebsocketWatcher{
		conn: conn,
		ch:   make(chan *WebsocketWatcherMessage, WebsocketWatcherBufferLength),
	}
}

func (ws *WebsocketWatcher) Send(req *dns.Msg, proto dnsutil.Proto, remoteAddr net.Addr, connState *tls.ConnectionState) {
	select {
	case ws.ch <- &WebsocketWatcherMessage{req, proto, remoteAddr, connState, ws.conn.Subprotocol(), uint32(time.Now().Unix())}:
	default:
		// buffer is full or watcher is done (nil ch)
	}
}

func (ws *WebsocketWatcher) WriteLoop(ctx context.Context) {
	defer func() {
		ws.ch = nil
	}()
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		select {
		case msg := <-ws.ch:
			ws.conn.WriteJSON(msg)
		case <-ctx.Done():
			return
		}
	}
}

type WebsocketHandler struct {
	*websocket.Upgrader
	WatcherHub
}

func NewWebsocketHandler(watcherHub WatcherHub) *WebsocketHandler {
	return &WebsocketHandler{
		Upgrader: &websocket.Upgrader{
			ReadBufferSize:  1024,
			WriteBufferSize: 1024,
			Subprotocols:    []string{"full"},
			CheckOrigin:     func(_ *http.Request) bool { return true },
		},
		WatcherHub: watcherHub,
	}
}

func (h *WebsocketHandler) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	watcherId := req.PathValue("watcher")
	// validate request
	if len(watcherId) == 0 || !websocket.IsWebSocketUpgrade(req) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// accept websocket request, defer close
	conn, err := h.Upgrade(w, req, nil)
	if err != nil {
		// Upgrade replies to the client with an HTTP error
		return
	}
	defer conn.Close()
	// check if watcher already exists
	if h.IsRegistered(watcherId) {
		conn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(4000, "watcher already exists"),
			time.Now().Add(WebsocketWriteWait),
		)
		return
	}
	// add watcher, defer delete
	watcher := NewWebsocketWatcher(conn)
	err = h.Register(watcherId, watcher)
	if err != nil {
		// probably too many current watchers
		log.Printf("[error] WatcherHub.SetWatcher: %v", err)
		conn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseInternalServerErr, ""),
			time.Now().Add(WebsocketWriteWait),
		)
		return
	}
	defer h.Unregister(watcherId)
	// set websocket options
	conn.SetReadLimit(512)
	// setup context
	ctx, cancel := context.WithDeadline(req.Context(), time.Now().Add(WebsocketWatcherMaxLife))
	defer cancel()
	// gracefully close websocket at end of context unless canceling early
	stopClose := context.AfterFunc(ctx, func() {
		conn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
			time.Now().Add(WebsocketWriteWait),
		)
		time.Sleep(WebsocketCloseWait) // grace period to receive close message back from client
		conn.Close()
	})
	defer stopClose()
	// write loop
	go watcher.WriteLoop(ctx)
	// read loop
	for {
		_, _, err := conn.NextReader()
		if err != nil {
			return
		}
	}
}
