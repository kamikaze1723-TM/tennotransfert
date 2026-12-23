package main

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const ssdpAdresse = "239.255.255.250:1900"

type upnpService struct {
	Type string `xml:"serviceType"`
	URL  string `xml:"controlURL"`
}
type upnpAppareil struct {
	Services  []upnpService  `xml:"serviceList>service"`
	Appareils []upnpAppareil `xml:"deviceList>device"`
}

func (a upnpAppareil) wan() *upnpService {
	for _, s := range a.Services {
		if strings.Contains(s.Type, ":WANIPConnection:") || strings.Contains(s.Type, ":WANPPPConnection:") {
			return &s
		}
	}
	for _, e := range a.Appareils {
		if s := e.wan(); s != nil {
			return s
		}
	}
	return nil
}

var webUPnP = http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}

var errPasDeBox = errors.New("aucune box compatible UPnP trouvée")

// refus : la box a répondu, mais ne veut pas de ce port.
type refus struct{ code string }

func (r refus) Error() string {
	switch r.code {
	case "718":
		return "la box refuse : port déjà pris ou hors de ta plage (code UPnP 718)"
	}
	return "la box refuse (code UPnP " + r.code + ")"
}

// portsAEssayer : le port voulu, puis d'autres répartis sur les quatre quarts de
// la plage, car une IPv4 partagée (Free sans « full stack ») n'en donne qu'un quart.
func portsAEssayer(voulu int) []int {
	ports := []int{voulu}
	for _, p := range []int{28443, 38443, 58443, 9443, 18443, 48443, 62443, 13443, 31443, 41443, 54443} {
		if p == voulu {
			continue
		}
		if l, err := net.Listen("tcp", fmt.Sprintf(":%d", p)); err == nil {
			l.Close()
			ports = append(ports, p)
		}
	}
	return ports
}

func soap(ctrl, typ, action, args string) (string, error) {
	corps := `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:` +
		action + ` xmlns:u="` + typ + `">` + args + `</u:` + action + `></s:Body></s:Envelope>`
	req, err := http.NewRequest("POST", ctrl, bytes.NewBufferString(corps))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header["SOAPAction"] = []string{`"` + typ + "#" + action + `"`}
	r, err := webUPnP.Do(req)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if r.StatusCode != 200 {
		m := regexp.MustCompile(`<errorCode>\s*(\d+)`).FindSubmatch(b)
		if m != nil {
			return "", refus{string(m[1])}
		}
		return "", fmt.Errorf("la box refuse (HTTP %d)", r.StatusCode)
	}
	return string(b), nil
}

// ouvrirPort redirige vers ce PC le premier port que la box accepte.
// Rend ce port et l'IP externe vue par la box.
func ouvrirPort(ssdp string, locale net.IP, ports []int) (int, string, func(), error) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: locale})
	if err != nil {
		return 0, "", nil, err
	}
	defer pc.Close()
	dst, err := net.ResolveUDPAddr("udp4", ssdp)
	if err != nil {
		return 0, "", nil, err
	}
	for _, st := range []string{"urn:schemas-upnp-org:device:InternetGatewayDevice:1", "urn:schemas-upnp-org:device:InternetGatewayDevice:2"} {
		m := "M-SEARCH * HTTP/1.1\r\nHOST: " + ssdpAdresse + "\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: " + st + "\r\n\r\n"
		pc.WriteTo([]byte(m), dst)
		pc.WriteTo([]byte(m), dst)
	}
	pc.SetReadDeadline(time.Now().Add(4 * time.Second))
	reLoc := regexp.MustCompile(`(?im)^location:\s*(\S+)`)
	vus := map[string]bool{}
	buf := make([]byte, 4096)
	var dernier error
	for {
		n, src, err := pc.ReadFromUDP(buf)
		if err != nil {
			break
		}
		m := reLoc.FindSubmatch(buf[:n])
		if m == nil || vus[string(m[1])] {
			continue
		}
		vus[string(m[1])] = true
		base, err := url.Parse(string(m[1]))
		// La description doit venir de l'appareil qui a répondu.
		if err != nil || base.Hostname() != src.IP.String() {
			continue
		}
		port, ext, fermer, err := rediriger(base, locale, ports)
		if err == nil {
			return port, ext, fermer, nil
		}
		dernier = err
	}
	if dernier != nil {
		return 0, "", nil, dernier
	}
	return 0, "", nil, errPasDeBox
}

func rediriger(base *url.URL, locale net.IP, ports []int) (int, string, func(), error) {
	r, err := webUPnP.Get(base.String())
	if err != nil {
		return 0, "", nil, err
	}
	defer r.Body.Close()
	var d struct {
		Base     string       `xml:"URLBase"`
		Appareil upnpAppareil `xml:"device"`
	}
	if err := xml.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&d); err != nil {
		return 0, "", nil, err
	}
	s := d.Appareil.wan()
	if s == nil {
		return 0, "", nil, errors.New("la box ne propose pas la redirection de port UPnP")
	}
	rel, err := url.Parse(strings.TrimSpace(s.URL))
	if err != nil {
		return 0, "", nil, err
	}
	abs := base.ResolveReference(rel)
	if abs.Host != base.Host { // un appareil du réseau ne doit pas nous faire écrire ailleurs
		return 0, "", nil, errors.New("la box donne une adresse de commande qui n'est pas la sienne")
	}
	ctrl := abs.String()
	var cible string
	port := 0
	for _, p := range ports {
		cible = fmt.Sprintf("<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>TCP</NewProtocol>", p)
		// Bail d'une heure, renouvelé à chaque passage : après un plantage, la box referme seule.
		// Code 725 : la box ne connaît que les redirections permanentes.
		for _, bail := range []int{3600, 0} {
			_, err = soap(ctrl, s.Type, "AddPortMapping", cible+fmt.Sprintf(
				"<NewInternalPort>%d</NewInternalPort><NewInternalClient>%s</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>TennoTransfert</NewPortMappingDescription><NewLeaseDuration>%d</NewLeaseDuration>",
				p, locale, bail))
			var r refus
			if !errors.As(err, &r) || r.code != "725" {
				break
			}
		}
		if err == nil {
			port = p
			break
		}
		if !errors.As(err, new(refus)) {
			break
		}
	}
	if port == 0 {
		return 0, "", nil, err
	}
	ext := ""
	if rep, err := soap(ctrl, s.Type, "GetExternalIPAddress", ""); err == nil {
		if m := regexp.MustCompile(`<NewExternalIPAddress>\s*([\d.]+)`).FindStringSubmatch(rep); m != nil {
			ext = m[1]
		}
	}
	return port, ext, func() { soap(ctrl, s.Type, "DeletePortMapping", cible) }, nil
}
