package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Moteur : tout l'état de l'application. mu protège les champs non atomiques,
// y compris ceux des partages et des réceptions.
type Moteur struct {
	mu         sync.Mutex
	dir        string
	racine     string // version serveur : seuls les dossiers sous cette racine sont accessibles
	proxy      bool   // version serveur : TLS assuré par un reverse proxy
	bureau     bool
	cfg        Config
	mdp        string
	partages   []*Partage
	receptions []*Reception
	cert       tls.Certificate
	certs      certsLus
	sansPrive  bool // version serveur : ne reçoit rien depuis une adresse interne
	envoi      limiteur
	recep      limiteur
	reseau     Reseau
	relance    chan struct{}

	domaine        Domaine
	certDomaine    atomic.Pointer[tls.Certificate]
	relanceDomaine chan struct{}
	notifier       func(titre, texte string)
}

func nouveauMoteur(dir string) (*Moteur, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	e, err := lireEtat(dir)
	if err != nil {
		return nil, fmt.Errorf("réglages illisibles (%s) : %w", filepath.Join(dir, "etat.json"), err)
	}
	c, err := identite(dir)
	if err != nil {
		return nil, err
	}
	return &Moteur{dir: dir, cfg: e.Config, mdp: e.MotDePasse, partages: e.Partages, receptions: e.Receptions,
		cert: c, relance: make(chan struct{}, 1), relanceDomaine: make(chan struct{}, 1), notifier: func(string, string) {}}, nil
}

func (m *Moteur) demarrer() {
	m.appliquerLimites()
	m.mu.Lock()
	for _, p := range m.partages {
		p.preparer()
		go m.analyser(p)
	}
	for _, r := range m.receptions {
		if r.Etat == enCours || r.Etat == enAttente {
			m.lancer(r)
		}
	}
	m.mu.Unlock()
	go m.boucleReseau()
	go m.boucleDomaine()
	go m.mesurer()
}

// sauver doit être appelé avec mu verrouillé.
func (m *Moteur) sauver() {
	b, err := json.MarshalIndent(etatDisque{m.cfg, m.mdp, m.partages, m.receptions}, "", "  ")
	if err == nil {
		err = ecrireAtomique(filepath.Join(m.dir, "etat.json"), b)
	}
	if err != nil {
		log.Println("sauvegarde impossible :", err)
	}
}

func (m *Moteur) appliquerLimites() {
	m.envoi.regler(m.cfg.DebitEnvoi)
	m.recep.regler(m.cfg.DebitRecep)
}

func (m *Moteur) regler(c Config) error {
	c.Adresse = strings.TrimSuffix(strings.TrimSpace(c.Adresse), "/")
	c.Cert, c.Cle = strings.TrimSpace(c.Cert), strings.TrimSpace(c.Cle)
	c.Service = nettoyerService(c.Service)
	if err := c.verifier(); err != nil {
		return err
	}
	if c.Reception != "" {
		p, err := m.dossierAutorise(c.Reception)
		if err != nil {
			return fmt.Errorf("dossier de réception : %w", err)
		}
		c.Reception = p
	}
	m.mu.Lock()
	av := m.cfg
	m.mu.Unlock()
	if m.bureau {
		if c.Demarrage != av.Demarrage {
			if err := demarrageAuto(c.Demarrage); err != nil {
				return fmt.Errorf("démarrage automatique : %w", err)
			}
		}
		if c.LiensApp != av.LiensApp {
			if err := enregistrerProtocole(c.LiensApp); err != nil {
				return fmt.Errorf("liens tennotransfert:// : %w", err)
			}
		}
	}
	m.mu.Lock()
	m.cfg = c
	m.appliquerLimites()
	m.sauver()
	m.mu.Unlock()
	m.reveillerReseau()
	return nil
}

func (m *Moteur) reveillerReseau() {
	select {
	case m.relance <- struct{}{}:
	default:
	}
}

// dossierAutorise rend le chemin réel d'un dossier existant, dans la racine permise.
func (m *Moteur) dossierAutorise(p string) (string, error) {
	p = strings.Trim(strings.TrimSpace(p), `"`)
	if p == "" {
		return "", errors.New("indique un dossier")
	}
	if !filepath.IsAbs(p) {
		return "", errors.New("indique le chemin complet du dossier")
	}
	p = filepath.Clean(p)
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	if m.racine != "" {
		rel, err := filepath.Rel(m.racine, p)
		if err != nil || !filepath.IsLocal(rel) {
			return "", fmt.Errorf("seuls les dossiers dans %s sont accessibles", m.racine)
		}
	}
	i, err := os.Stat(p)
	if err != nil {
		return "", errors.New("ce dossier n'existe pas ou n'est pas accessible")
	}
	if !i.IsDir() {
		return "", errors.New("c'est un fichier, choisis un dossier")
	}
	return p, nil
}

// ---- Mesure des vitesses, une fois par seconde ----

type compteur struct {
	total   atomic.Int64
	avant   int64
	vitesse float64
	calme   int
}

func (c *compteur) mesurer(dt float64) {
	n := c.total.Load()
	v := float64(n-c.avant) / dt
	c.avant = n
	c.vitesse = c.vitesse*0.6 + v*0.4
	if c.calme++; v > 0 {
		c.calme = 0
	}
	if c.calme >= 3 {
		c.vitesse = 0
	}
}

func (m *Moteur) mesurer() {
	veille := false
	av := time.Now()
	for range time.Tick(time.Second) {
		dt := time.Since(av).Seconds()
		av = time.Now()
		actif, change := false, false
		m.mu.Lock()
		for _, p := range m.partages {
			for _, v := range p.visiteurs {
				v.octets.mesurer(dt)
				actif = actif || v.octets.vitesse > 0
				if fait, _ := v.avancement(); !v.fini && p.total > 0 && fait >= p.total {
					v.fini = true
					p.Termines++
					change = true
					if m.cfg.Notifications {
						go m.notifier("Envoi terminé", "« "+p.Nom+" » a été envoyé en entier à "+v.ip+".")
					}
				}
			}
		}
		for _, r := range m.receptions {
			r.octets.mesurer(dt)
			actif = actif || r.Etat == enCours
		}
		if change {
			m.sauver()
		}
		voulu := actif && m.cfg.AntiVeille
		m.mu.Unlock()
		if m.bureau && voulu != veille {
			veille = voulu
			antiVeille(voulu)
		}
	}
}

// ---- Carte des blocs : le dossier découpé en cases de taille égale ----

const nbCases = 240

type carte struct {
	total int64
	cases [nbCases]atomic.Int64
}

func (c *carte) taille() int64 { return max(1, (c.total+nbCases-1)/nbCases) }

func (c *carte) ajouter(debut, n int64) {
	signe := int64(1)
	if n < 0 {
		signe, n = -1, -n
	}
	t := c.taille()
	for n > 0 {
		i := debut / t
		if i >= nbCases {
			return
		}
		k := min(n, (i+1)*t-debut)
		c.cases[i].Add(signe * k)
		debut += k
		n -= k
	}
}

func (c *carte) contenance(i int) int64 { return max(0, min(c.taille(), c.total-int64(i)*c.taille())) }

func (c *carte) fait() (n int64) {
	for i := range c.cases {
		n += max(0, min(c.cases[i].Load(), c.contenance(i)))
	}
	return
}

// texte : un caractère par case, de 0 (rien) à 9 (complet), « - » hors du dossier.
func (c *carte) texte() string {
	b := make([]byte, nbCases)
	for i := range b {
		m, n := c.contenance(i), c.cases[i].Load()
		switch {
		case m == 0:
			b[i] = '-'
		case n >= m:
			b[i] = '9'
		case n <= 0:
			b[i] = '0'
		default:
			b[i] = byte('1' + n*8/m)
		}
	}
	return string(b)
}

// ---- Limite de débit ----

type limiteur struct {
	mu    sync.Mutex
	debit atomic.Int64 // octets par seconde, 0 = illimité
	suite time.Time
}

func (l *limiteur) regler(mbit int) { l.debit.Store(int64(mbit) * 125000) }

// morceau : taille de lecture adaptée, petite quand le débit est faible.
func (l *limiteur) morceau() int {
	if d := l.debit.Load(); d > 0 && d < 8e6 {
		return 32 << 10
	}
	return 256 << 10
}

func (l *limiteur) attendre(ctx context.Context, n int) error {
	d := l.debit.Load()
	if d == 0 {
		return ctx.Err()
	}
	l.mu.Lock()
	t := time.Now()
	if l.suite.Before(t) {
		l.suite = t
	}
	pause := l.suite.Sub(t)
	l.suite = l.suite.Add(time.Duration(float64(n) / float64(d) * 1e9))
	l.mu.Unlock()
	return dormir(ctx, pause)
}

func dormir(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
