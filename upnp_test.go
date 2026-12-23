package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUPnP(t *testing.T) {
	var actions []string
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			io.WriteString(w, `<root xmlns="urn:schemas-upnp-org:device-1-0"><device><deviceList><device><deviceList><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl</controlURL></service></serviceList></device></deviceList></device></deviceList></device></root>`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		actions = append(actions, r.Header.Get("SOAPAction"))
		if strings.Contains(string(b), "<NewInternalPort>8443<") {
			w.WriteHeader(500)
			io.WriteString(w, "<errorCode>718</errorCode>")
			return
		}
		if strings.Contains(string(b), "AddPort") && !strings.Contains(string(b), "<NewInternalClient>127.0.0.1<") {
			w.WriteHeader(500)
		}
		io.WriteString(w, "<NewExternalIPAddress>1.2.3.4</NewExternalIPAddress>")
	}))
	defer h.Close()
	u, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	go func() {
		b := make([]byte, 2000)
		_, a, _ := u.ReadFrom(b)
		u.WriteTo([]byte("HTTP/1.1 200 OK\r\nLOCATION: "+h.URL+"/d.xml\r\n\r\n"), a)
	}()
	port, ext, fermer, err := ouvrirPort(u.LocalAddr().String(), net.IPv4(127, 0, 0, 1), portsAEssayer(8443))
	if err != nil || ext != "1.2.3.4" || port != 28443 {
		t.Fatal(ext, err)
	}
	fermer()
	if fmt.Sprint(len(actions)) != "4" || !strings.Contains(actions[3], "Delete") {
		t.Fatal(actions)
	}
}
