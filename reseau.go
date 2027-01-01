package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Reseau : ce que l'on sait de la connexion. Protégé par Moteur.mu.
type Reseau struct {
	Port       int    `json:"port"` // réellement ouvert sur ce PC, 0 = aucun
	Erreur     string `json:"erreur"`
	Locale     string `json:"locale"`
	Publique   string `json:"publique"`
	Box        string `json:"box"` // "ouvert", "refus", "absente", "desactive", "recherche"
	BoxDetail  string `json:"boxDetail"`
	IPBox      string `json:"ipBox"`
	VitesseLAN int    `json:"vitesseLan"` // Mbit/s de la carte réseau, 0 = inconnue
	Veille     bool   `json:"veille"`     // rien à partager : le port reste fermé

	arreter   func()
	signature string
	fermerBox func()
	portBox   int
}

// ---- HTTP et HTTPS sur le même port : on regarde le premier octet. ----

type connLue struct {
	net.Conn
	r *bufio.Reader
}

func (c *connLue) Read(b []byte) (int, error) { return c.r.Read(b) }

type ecouteur struct {
	net.Listener
	c   chan net.Conn
	fin chan struct{}
}

func (e *ecouteur) Accept() (net.Conn, error) {
	select {
	case c := <-e.c:
		return c, nil
	case <-e.fin:
		return nil, net.ErrClosed
	}
}

func aiguiller(ln net.Listener) (clair, chiffre *ecouteur) {
	fin := make(chan struct{})
	clair = &ecouteur{ln, make(chan net.Conn), fin}
	chiffre = &ecouteur{ln, make(chan net.Conn), fin}
	go func() {
		defer close(fin)
		for {
			c, err := ln.Accept()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			go func() {
				c.SetReadDeadline(time.Now().Add(15 * time.Second))
				r := bufio.NewReader(c)
				b, err := r.Peek(1)
				if err != nil {
					c.Close()
					return
				}
				c.SetReadDeadline(time.Time{})
				dest := clair
				if b[0] == 0x16 { // début d'une poignée de main TLS
					dest = chiffre
				}
				select {
				case dest.c <- &connLue{c, r}:
				case <-fin:
					c.Close()
				}
			}()
		}
	}()
	return
}

// servirDouble sert enClair en HTTP et chiffre en HTTPS sur le même écouteur.
// Le certificat est choisi à chaque connexion : un renouvellement est pris sans redémarrer.
func servirDouble(ln net.Listener, cert func(*tls.ClientHelloInfo) (*tls.Certificate, error), enClair, chiffre http.Handler) (arreter func()) {
	muet := log.New(io.Discard, "", 0)
	a, b := aiguiller(ln)
	s1 := &http.Server{Handler: enClair, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute, ErrorLog: muet}
	s2 := &http.Server{Handler: chiffre, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute, ErrorLog: muet,
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}}
	go s1.Serve(a)
	go s2.Serve(tls.NewListener(b, &tls.Config{GetCertificate: cert, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}))
	return func() { ln.Close(); s1.Close(); s2.Close() }
}

// certsLus garde le certificat personnalisé en mémoire et le relit quand ses fichiers changent.
type certsLus struct {
	mu     sync.Mutex
	vu     time.Time
	source string
	cert   tls.Certificate
	ok     bool
}

func (m *Moteur) certificat(c Config) tls.Certificate {
	if c.Cert == "" {
		return m.cert
	}
	l := &m.certs
	l.mu.Lock()
	defer l.mu.Unlock()
	if time.Since(l.vu) > 30*time.Second || !strings.HasPrefix(l.source, c.Cert+"\n"+c.Cle+"\n") {
		l.vu = time.Now()
		source := c.Cert + "\n" + c.Cle + "\n"
		for _, f := range []string{c.Cert, c.Cle} {
			if i, err := os.Stat(f); err == nil {
				source += fmt.Sprint(i.ModTime().UnixNano(), i.Size(), " ")
			}
		}
		if source != l.source || !l.ok {
			x, err := tls.LoadX509KeyPair(c.Cert, c.Cle)
			if l.source, l.ok = source, err == nil; l.ok {
				l.cert = x
			}
		}
	}
	if l.ok {
		return l.cert
	}
	return m.cert
}

// lien construit le lien à envoyer. Le jeton est après le # : il ne circule jamais en clair.
func (m *Moteur) lien(p *Partage) string {
	if l := m.lienDomaine(p); l != "" {
		return l
	}
	return m.lienDirect(p)
}

func (m *Moteur) lienDirect(p *Partage) string {
	port := m.cfg.PortPublic
	if port == 0 {
		port = m.reseau.Port
	}
	a := m.cfg.Adresse
	if strings.HasPrefix(a, "https://") || strings.HasPrefix(a, "http://") {
		return a + "/#" + p.Jeton // reverse proxy : l'adresse est complète
	}
	if a == "" {
		a = m.reseau.Publique
	}
	if a == "" || port == 0 {
		return ""
	}
	return m.lienVers(p, a, port)
}

func (m *Moteur) lienVers(p *Partage, hote string, port int) string {
	hp := net.JoinHostPort(strings.Trim(hote, "[]"), fmt.Sprint(port))
	if m.cfg.Cert != "" && net.ParseIP(hote) == nil {
		return "https://" + hp + "/#" + p.Jeton // vrai certificat : vérification normale
	}
	return "http://" + hp + "/#" + p.Jeton + "." + empreinte(m.certificat(m.cfg).Certificate[0])
}

func (m *Moteur) ouvrir(port int, c Config) error {
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return err
	}
	var enClair http.Handler = http.HandlerFunc(servirAccueil) // jamais de fichiers en clair
	if m.proxy {
		enClair = m
	}
	arr := servirDouble(ln, m.choisirCertificat(func() tls.Certificate { return m.certificat(c) }), enClair, m)
	m.mu.Lock()
	m.reseau.arreter, m.reseau.Port, m.reseau.Erreur, m.reseau.Veille = arr, port, "", false
	m.mu.Unlock()
	return nil
}

func (m *Moteur) fermerEcoute() {
	m.mu.Lock()
	f := m.reseau.arreter
	m.reseau.arreter, m.reseau.Port = nil, 0
	m.mu.Unlock()
	if f != nil {
		f()
	}
}

func (m *Moteur) fermerBox() {
	m.mu.Lock()
	f := m.reseau.fermerBox
	m.reseau.fermerBox, m.reseau.portBox = nil, 0
	m.mu.Unlock()
	if f != nil {
		f()
	}
}

func (m *Moteur) fermerReseau() {
	m.fermerEcoute()
	m.fermerBox()
}

func (m *Moteur) boucleReseau() {
	for {
		d := m.passerReseau()
		m.reveillerDomaine()
		select {
		case <-m.relance:
		case <-time.After(d):
		}
	}
}

func (m *Moteur) passerReseau() time.Duration {
	m.mu.Lock()
	c := m.cfg
	sig := fmt.Sprint(c.Port, c.Cert, c.Cle)
	port, change := m.reseau.Port, sig != m.reseau.signature
	m.reseau.signature = sig
	utile := false
	for _, p := range m.partages {
		utile = utile || !p.Pause && !p.expire()
	}
	m.mu.Unlock()

	// Rien à partager : aucun port ouvert, ni sur ce PC ni sur la box.
	if !utile {
		m.fermerReseau()
		locale, publique := ipLocale(), ipPublique()
		m.mu.Lock()
		defer m.mu.Unlock()
		m.reseau.Locale, m.reseau.VitesseLAN = locale.String(), vitesseCarte(locale)
		if publique != "" {
			m.reseau.Publique = publique
		}
		m.reseau.Veille, m.reseau.Erreur, m.reseau.Box, m.reseau.BoxDetail, m.reseau.IPBox = true, "", "", "", ""
		return 20 * time.Minute
	}

	if change || port == 0 {
		m.fermerReseau()
		candidats := []int{c.Port}
		if c.PortAuto {
			candidats = portsAEssayer(c.Port)
		}
		port = 0
		var err error
		for _, p := range candidats {
			if err = m.ouvrir(p, c); err == nil {
				port = p
				break
			}
		}
		if port == 0 {
			m.mu.Lock()
			m.reseau.Erreur = fmt.Sprintf("Le port %d est déjà utilisé sur ce PC. Choisis-en un autre dans Connexion.", c.Port)
			m.mu.Unlock()
			return time.Minute
		}
	}

	locale := ipLocale()
	publique := ipPublique()
	m.mu.Lock()
	m.reseau.Locale = locale.String()
	if publique != "" {
		m.reseau.Publique = publique
	}
	m.reseau.VitesseLAN = vitesseCarte(locale)
	ancien := m.reseau.portBox
	m.mu.Unlock()

	box, detail, ipBox := "desactive", "", ""
	if c.UPnP {
		m.mu.Lock()
		if m.reseau.Box == "" || m.reseau.Box == "desactive" {
			m.reseau.Box = "recherche"
		}
		m.mu.Unlock()
		ports := []int{port}
		if c.PortAuto && c.PortPublic == 0 && ancien == 0 {
			ports = append(ports, portsAEssayer(port)[1:]...)
		}
		ouvert, ext, fermer, err := ouvrirPort(ssdpAdresse, locale, ports)
		switch {
		case err != nil:
			box, detail = "refus", err.Error()
			if errors.Is(err, errPasDeBox) {
				box = "absente"
			}
		default:
			box, ipBox = "ouvert", ext
			m.mu.Lock()
			m.reseau.fermerBox, m.reseau.portBox = fermer, ouvert
			m.mu.Unlock()
			if ouvert != port {
				m.fermerEcoute()
				if err := m.ouvrir(ouvert, c); err != nil {
					m.fermerBox()
					return 5 * time.Second
				}
				port = ouvert
			}
		}
	} else if ancien != 0 {
		m.fermerBox()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reseau.Box, m.reseau.BoxDetail, m.reseau.IPBox = box, detail, ipBox
	if m.cfg.Port == c.Port && port != c.Port { // on garde le port accepté : les liens restent stables
		m.cfg.Port = port
		m.reseau.signature = fmt.Sprint(port, c.Cert, c.Cle)
		m.sauver()
	}
	switch {
	case publique == "":
		return 30 * time.Second
	case c.UPnP && box != "ouvert":
		return 5 * time.Minute
	}
	return 20 * time.Minute
}

func ipPublique() string {
	c := http.Client{Timeout: 5 * time.Second}
	for _, u := range []string{"https://api.ipify.org", "https://ipv4.icanhazip.com"} {
		r, err := c.Get(u)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(r.Body, 64))
		r.Body.Close()
		if ip := net.ParseIP(strings.TrimSpace(string(b))); ip != nil && ip.To4() != nil {
			return ip.String()
		}
	}
	return ""
}

func ipLocale() net.IP {
	// N'envoie rien : demande juste au système quelle interface serait utilisée.
	c, err := net.Dial("udp4", "8.8.8.8:53")
	if err != nil {
		return net.IPv4(127, 0, 0, 1)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP
}

// testerAcces essaie de se joindre soi-même par l'adresse publique. Un succès
// prouve l'ouverture ; un échec ne prouve rien, beaucoup de box refusent ce détour.
func (m *Moteur) testerAcces(ctx context.Context) (bool, string) {
	m.mu.Lock()
	conf, ouvert, connu := m.cfg, m.reseau.Port, m.domaine.id != nil
	m.mu.Unlock()
	if conf.parDomaine() && ouvert != 0 && connu { // l'annuaire essaie de se connecter à ce PC, de l'extérieur
		if r, err := m.presenter(ctx, conf, ouvert); err == nil {
			if r.Joignable {
				return true, "Ton PC a été joint depuis Internet. Tout est bon."
			}
			return false, "Ton PC n'a pas pu être joint depuis Internet. Vérifie le port sur ta box et le pare-feu de ce PC."
		}
	}
	m.mu.Lock()
	hote, port, emp := m.cfg.Adresse, m.cfg.PortPublic, empreinte(m.certificat(m.cfg).Certificate[0])
	if hote == "" {
		hote = m.reseau.Publique
	}
	if port == 0 {
		port = m.reseau.Port
	}
	veille := m.reseau.Veille
	m.mu.Unlock()
	if veille {
		return false, "Rien n'est partagé pour l'instant : le port reste fermé. Crée un partage, puis refais le test."
	}
	if hote == "" || port == 0 {
		return false, "Adresse publique inconnue : vérifie ta connexion Internet."
	}
	if strings.Contains(hote, "://") {
		return false, "Avec une adresse complète, ouvre simplement un lien depuis un autre réseau."
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 6 * time.Second}, Config: &tls.Config{InsecureSkipVerify: true}}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(hote, fmt.Sprint(port)))
	if err != nil {
		return false, "Pas de réponse depuis ton propre réseau. Beaucoup de box bloquent ce test : pour en être sûr, ouvre un lien sur ton téléphone, Wi-Fi coupé."
	}
	defer c.Close()
	if empreinte(c.(*tls.Conn).ConnectionState().PeerCertificates[0].Raw) != emp {
		return false, "Un autre appareil répond sur ce port. Change de port."
	}
	return true, "Ton PC répond sur son adresse publique. Le port est ouvert."
}
