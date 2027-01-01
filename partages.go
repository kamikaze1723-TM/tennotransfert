package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed web/page.html
var pageDestinataire []byte

type fichier struct {
	ID     string `json:"i"` // dépend du chemin, de la taille et de la date : reste juste après une actualisation
	Chemin string `json:"p"`
	Taille int64  `json:"s"`
	Mtime  int64  `json:"m"`           // millisecondes
	Exec   bool   `json:"x,omitempty"` // exécutable sous Linux
	debut  int64  // position dans le dossier mis bout à bout
}

type liste struct {
	Nom      string    `json:"nom"`
	Total    int64     `json:"total"`
	Dossiers []string  `json:"dossiers"`
	Fichiers []fichier `json:"fichiers"`
	Exe      bool      `json:"exe"`
}

type Partage struct {
	ID     string `json:"id"`
	Nom    string `json:"nom"`
	Chemin string `json:"chemin"`
	// Elements limite le partage à certains fichiers ou dossiers de Chemin ; vide = tout.
	Elements []string `json:"elements,omitempty"`
	Jeton    string   `json:"jeton"`
	Cree     int64    `json:"cree"`
	Expire   int64    `json:"expire"` // secondes Unix, 0 = jamais
	Pause    bool     `json:"pause"`
	Termines int      `json:"termines"`

	analyse   bool
	erreur    string
	ignores   int
	sensibles int
	total     int64
	nb        int
	parID     map[string]fichier
	json      []byte
	visiteurs map[string]*visiteur
	bloque    atomic.Bool // coupe aussi les envois en cours
}

type visiteur struct {
	ip      string
	octets  compteur
	carte   carte
	dernier time.Time
	fini    bool
	// Ce que le destinataire dit avoir reçu, y compris avant une reprise.
	annonce     string
	annonceFait int64
}

func (v *visiteur) avancement() (int64, string) {
	if v.annonce != "" {
		return v.annonceFait, v.annonce
	}
	return v.carte.fait(), v.carte.texte()
}

var carteValide = regexp.MustCompile(`^[0-9-]{240}$`)

func (p *Partage) preparer() {
	p.visiteurs = map[string]*visiteur{}
	p.bloque.Store(p.Pause)
}

func (p *Partage) expire() bool { return p.Expire > 0 && time.Now().Unix() >= p.Expire }

func scanner(racine, nom string, seulement []string) (*liste, int, error) {
	l := &liste{Nom: nom, Dossiers: []string{}, Fichiers: []fichier{}}
	ignores := 0
	err := filepath.WalkDir(racine, func(p string, d fs.DirEntry, err error) error {
		if p == racine {
			return err
		}
		if err != nil {
			ignores++
			return nil
		}
		rel, err := filepath.Rel(racine, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if len(seulement) > 0 && !strings.Contains(rel, "/") && !slices.Contains(seulement, rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			l.Dossiers = append(l.Dossiers, rel)
			return nil
		}
		i, err := d.Info()
		if err != nil || !d.Type().IsRegular() || strings.Contains(rel, suffixe) || strings.Contains(rel, `\`) {
			ignores++ // liens symboliques, fichiers illisibles, réceptions inachevées
			return nil
		}
		f := fichier{Chemin: rel, Taille: i.Size(), Mtime: i.ModTime().UnixMilli(), debut: l.Total, Exec: !estWindows && i.Mode()&0o100 != 0}
		s := sha256.Sum256(fmt.Appendf(nil, "%s\n%d\n%d", f.Chemin, f.Taille, f.Mtime))
		f.ID = hex.EncodeToString(s[:12])
		l.Fichiers = append(l.Fichiers, f)
		l.Total += f.Taille
		return nil
	})
	return l, ignores, err
}

// sensible : un nom qu'on partage rarement exprès (clés, mots de passe, dépôt de code).
func sensible(rel string) bool {
	n := strings.ToLower(rel[strings.LastIndex(rel, "/")+1:])
	switch n {
	case ".env", ".git", ".ssh", ".gnupg", ".aws", ".kube", ".npmrc", ".netrc", ".htpasswd", "id_rsa", "id_ed25519", "wallet.dat":
		return true
	}
	return slices.Contains([]string{".pem", ".key", ".kdbx", ".pfx", ".p12", ".ppk"}, filepath.Ext(n))
}

func (m *Moteur) analyser(p *Partage) {
	m.mu.Lock()
	if p.analyse {
		m.mu.Unlock()
		return
	}
	p.analyse = true
	m.mu.Unlock()

	l, ignores, err := scanner(p.Chemin, p.Nom, p.Elements)
	var b []byte
	if err == nil {
		l.Exe = exeWindows() != ""
		b, err = json.Marshal(l)
	}
	if err == nil && len(b) > listeMax {
		err = errors.New("trop de fichiers pour un seul lien, partage plutôt ses sous-dossiers un par un")
	}
	sensibles := 0
	if err == nil {
		for _, d := range l.Dossiers {
			if sensible(d) {
				sensibles++
			}
		}
		for _, f := range l.Fichiers {
			if sensible(f.Chemin) {
				sensibles++
			}
		}
	}
	if err == nil && len(p.Elements) > 0 && len(l.Fichiers)+len(l.Dossiers) == 0 {
		err = errors.New("les fichiers choisis n'existent plus")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p.analyse, p.erreur = false, ""
	if err != nil {
		p.erreur = "Dossier illisible : " + err.Error()
		return
	}
	p.json, p.nb, p.ignores, p.sensibles = b, len(l.Fichiers), ignores, sensibles
	if p.total != l.Total {
		p.visiteurs = map[string]*visiteur{} // la carte n'a plus la même échelle
	}
	p.total = l.Total
	p.parID = make(map[string]fichier, len(l.Fichiers))
	for _, f := range l.Fichiers {
		p.parID[f.ID] = f
	}
}

func (m *Moteur) partager(chemin string, elements []string, heures int) (*Partage, error) {
	chemin, err := m.dossierAutorise(chemin)
	if err != nil {
		return nil, err
	}
	nom := filepath.Base(chemin)
	if strings.ContainsAny(nom, `/\:`) || nom == "." { // racine d'un disque
		nom = "Disque " + strings.Trim(filepath.VolumeName(chemin), `:\`)
	}
	for _, e := range elements {
		if !nomSur(e) || strings.Contains(e, "/") {
			return nil, errors.New("fichier refusé : " + e)
		}
		if _, err := os.Lstat(filepath.Join(chemin, e)); err != nil {
			return nil, errors.New("fichier introuvable : " + e)
		}
	}
	slices.Sort(elements)
	elements = slices.Compact(elements)
	if len(elements) == 1 { // chez le destinataire, le fichier arrive dans un dossier à son nom
		if n := strings.TrimRight(strings.TrimSuffix(elements[0], filepath.Ext(elements[0])), ". "); n != "" {
			nom = n
		}
	}
	p := &Partage{Elements: elements, ID: alea(6), Nom: nom, Chemin: chemin, Jeton: alea(18), Cree: time.Now().Unix()}
	if heures > 0 {
		p.Expire = time.Now().Add(time.Duration(heures) * time.Hour).Unix()
	}
	p.preparer()
	m.mu.Lock()
	for _, q := range m.partages {
		if q.Chemin == chemin && slices.Equal(q.Elements, elements) && !q.expire() {
			m.mu.Unlock()
			return nil, errors.New("c'est déjà partagé")
		}
	}
	m.partages = append([]*Partage{p}, m.partages...)
	m.sauver()
	m.mu.Unlock()
	m.reveillerReseau() // le port ne s'ouvre que s'il y a quelque chose à partager
	go m.analyser(p)
	return p, nil
}

func (m *Moteur) actionPartage(id, action string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := slices.IndexFunc(m.partages, func(p *Partage) bool { return p.ID == id })
	if i < 0 {
		return errors.New("partage introuvable")
	}
	p := m.partages[i]
	switch action {
	case "pause", "reprise":
		p.Pause = action == "pause"
		p.bloque.Store(p.Pause)
	case "actualiser":
		go m.analyser(p)
	case "nouveau-lien":
		p.Jeton = alea(18)
		p.visiteurs = map[string]*visiteur{}
	case "supprimer":
		p.bloque.Store(true)
		m.partages = slices.Delete(m.partages, i, i+1)
	default:
		return errors.New("action inconnue")
	}
	m.sauver()
	m.reveillerReseau()
	return nil
}

// ---- Côté Internet ----

func ipClient(r *http.Request, proxy bool) string {
	if proxy {
		// Dernière adresse de la liste : celle qu'a ajoutée notre propre proxy.
		if l := strings.Split(r.Header.Get("X-Forwarded-For"), ","); l[len(l)-1] != "" {
			return strings.TrimSpace(l[len(l)-1])
		}
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	return ip
}

func servirAccueil(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "méthode refusée", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	w.Write(pageDestinataire)
}

// ServeHTTP : /{jeton}/liste, /{jeton}/b/{fichier}, /{jeton}/tennotransfert.exe
func (m *Moteur) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if m.autoriserPage(w, r) {
		return
	}
	jeton, reste, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if !ok || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		servirAccueil(w, r)
		return
	}
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")

	m.mu.Lock()
	var p *Partage
	for _, q := range m.partages {
		if subtle.ConstantTimeCompare([]byte(q.Jeton), []byte(jeton)) == 1 && !q.expire() {
			p = q
		}
	}
	if p == nil {
		m.mu.Unlock()
		http.Error(w, "ce lien n'est plus valide", http.StatusNotFound)
		return
	}
	for range 100 { // dossier encore en lecture : on patiente jusqu'à 20 s
		if p.Pause || p.json != nil || p.erreur != "" {
			break
		}
		m.mu.Unlock()
		time.Sleep(200 * time.Millisecond)
		m.mu.Lock()
	}
	if p.Pause || p.json == nil {
		m.mu.Unlock()
		http.Error(w, "partage en pause ou en préparation", http.StatusServiceUnavailable)
		return
	}
	contenu := p.json
	ip := ipClient(r, m.proxy)
	v := p.visiteurs[ip]
	if v == nil {
		if len(p.visiteurs) > 500 {
			clear(p.visiteurs)
		}
		v = &visiteur{ip: ip, carte: carte{total: p.total}}
		p.visiteurs[ip] = v
	}
	v.dernier = time.Now()
	if reste == "avancement" {
		n, err := strconv.ParseInt(r.URL.Query().Get("fait"), 10, 64)
		if c := r.URL.Query().Get("carte"); err == nil && n >= 0 && carteValide.MatchString(c) {
			v.annonce, v.annonceFait = c, min(n, p.total)
		}
		m.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	f, connu := p.parID[strings.TrimPrefix(reste, "b/")]
	m.mu.Unlock()

	switch {
	case reste == "liste":
		h.Set("Content-Type", "application/json")
		w.Write(contenu)
	case reste == "tennotransfert.exe" && exeWindows() != "":
		h.Set("Content-Disposition", `attachment; filename="TennoTransfert.exe"`)
		http.ServeFile(w, r, exeWindows())
	case strings.HasPrefix(reste, "b/") && connu:
		m.envoyer(w, r, p, v, f)
	default:
		http.Error(w, "fichier modifié ou retiré chez l'expéditeur", http.StatusGone)
	}
}

func (m *Moteur) envoyer(w http.ResponseWriter, r *http.Request, p *Partage, v *visiteur, f fichier) {
	// os.Root empêche de sortir du dossier partagé, même par un lien symbolique.
	racine, err := os.OpenRoot(p.Chemin)
	if err != nil {
		http.Error(w, "dossier inaccessible chez l'expéditeur", http.StatusServiceUnavailable)
		return
	}
	defer racine.Close()
	o, err := racine.Open(filepath.FromSlash(f.Chemin))
	if err != nil {
		http.Error(w, "fichier illisible chez l'expéditeur", http.StatusForbidden)
		return
	}
	defer o.Close()
	i, err := o.Stat()
	if err != nil || !i.Mode().IsRegular() || i.Size() != f.Taille || i.ModTime().UnixMilli() != f.Mtime {
		http.Error(w, "fichier modifié chez l'expéditeur : il doit actualiser le partage", http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment")
	s := &sortie{ResponseWriter: w, ctl: http.NewResponseController(w), ctx: r.Context(), m: m, p: p, v: v, src: &position{File: o}, debut: f.debut}
	http.ServeContent(s, r, "", time.Time{}, s.src)
}

type position struct {
	*os.File
	pos int64
}

func (p *position) Read(b []byte) (int, error) {
	n, err := p.File.Read(b)
	p.pos += int64(n)
	return n, err
}

func (p *position) Seek(o int64, w int) (int64, error) {
	n, err := p.File.Seek(o, w)
	p.pos = n
	return n, err
}

// sortie applique la limite de débit, compte et sait s'arrêter en cours de route.
type sortie struct {
	http.ResponseWriter
	ctl   *http.ResponseController
	ctx   context.Context
	m     *Moteur
	p     *Partage
	v     *visiteur
	src   *position
	debut int64
}

var tampons = sync.Pool{New: func() any { b := make([]byte, 256<<10); return &b }}

func (s *sortie) ReadFrom(r io.Reader) (total int64, err error) {
	tb := tampons.Get().(*[]byte)
	defer tampons.Put(tb)
	for {
		if s.p.bloque.Load() || s.p.expire() {
			return total, errors.New("partage arrêté")
		}
		ici := s.debut + s.src.pos
		n, errL := r.Read((*tb)[:s.m.envoi.morceau()])
		if n > 0 {
			if err := s.m.envoi.attendre(s.ctx, n); err != nil {
				return total, err
			}
			s.ctl.SetWriteDeadline(time.Now().Add(2 * time.Minute))
			k, err := s.ResponseWriter.Write((*tb)[:n])
			total += int64(k)
			s.v.octets.total.Add(int64(k))
			s.v.carte.ajouter(ici, int64(k))
			if err != nil {
				return total, err
			}
		}
		if errL == io.EOF {
			s.ctl.SetWriteDeadline(time.Time{})
			return total, nil
		}
		if errL != nil {
			return total, errL
		}
	}
}

// exeWindows : le programme à proposer au destinataire. Sous Linux, un
// tennotransfert.exe posé à côté du binaire.
var exeWindows = sync.OnceValue(func() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if runtime.GOOS != "windows" {
		exe = filepath.Join(filepath.Dir(exe), "tennotransfert.exe")
	}
	if _, err := os.Stat(exe); err != nil {
		return ""
	}
	return exe
})
