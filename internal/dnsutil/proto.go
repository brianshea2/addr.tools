package dnsutil

import (
	"net"

	"github.com/miekg/dns"
)

type Proto int

const (
	_ Proto = iota
	UDP
	TCP
	TLS
	QUIC
)

func GetProtocol(w dns.ResponseWriter) Proto {
	switch a := w.LocalAddr().(type) {
	case *net.UDPAddr:
		switch a.Port {
		case 53:
			return UDP
		case 853:
			return QUIC
		}
	case *net.TCPAddr:
		switch a.Port {
		case 53:
			return TCP
		case 853:
			return TLS
		}
	}
	return Proto(0)
}

func (p Proto) String() string {
	switch p {
	case UDP:
		return "UDP"
	case TCP:
		return "TCP"
	case TLS:
		return "TLS"
	case QUIC:
		return "QUIC"
	}
	return "Unknown Protocol"
}
