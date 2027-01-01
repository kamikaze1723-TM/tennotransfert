package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// depot : un élément glissé dans la fenêtre. Le navigateur cache son chemin,
// il ne donne que de quoi le reconnaître.
type depot struct {
	Nom     string
	Dossier bool
	Taille  int64
	Modifie int64    // millisecondes
	Enfants []string // quelques noms contenus, pour un dossier
}

// dureeDepot : un partage créé sans passer par la fenêtre de choix expire au bout de 7 jours.
const dureeDepot = 7 * 24

var errDepot = errors.New("impossible de savoir où se trouve cet élément, choisis-le ici")

func (d depot) dans(parent string) bool {
	if !nomSur(d.Nom) {
		return false
	}
	p := filepath.Join(parent, d.Nom)
	i, err := os.Stat(p)
	if err != nil || i.IsDir() != d.Dossier {
		return false
	}
	if !d.Dossier {
		return i.Size() == d.Taille && i.ModTime().UnixMilli() == d.Modifie
	}
	for _, e := range d.Enfants {
		if !nomSur(e) {
			return false
		}
		if _, err := os.Lstat(filepath.Join(p, e)); err != nil {
			return false
		}
	}
	return true
}

// chercherDepot parcourt le dossier personnel et les disques montés. Il ne rend
// rien s'il n'a pas pu tout regarder à temps : il pourrait y avoir un doublon.
func chercherDepot(ds []depot, duree time.Duration) []string {
	fin := time.Now().Add(duree)
	trouves := []string{}
	h, err := os.UserHomeDir()
	if err != nil {
		return trouves
	}
	type lieu struct {
		p    string
		prof int
	}
	file := []lieu{{h, 0}}
	for _, l := range lecteurs() {
		if l != "/" {
			file = append(file, lieu{l, 0})
		}
	}
	for len(file) > 0 {
		if time.Now().After(fin) {
			return []string{}
		}
		l := file[0]
		file = file[1:]
		es, _ := os.ReadDir(l.p)
		noms := make(map[string]bool, len(es))
		for _, e := range es {
			noms[e.Name()] = true
			if e.IsDir() && e.Name()[0] != '.' && l.prof < 6 {
				file = append(file, lieu{filepath.Join(l.p, e.Name()), l.prof + 1})
			}
		}
		if !slices.ContainsFunc(ds, func(d depot) bool { return !noms[d.Nom] || !d.dans(l.p) }) && !slices.Contains(trouves, l.p) {
			trouves = append(trouves, l.p)
		}
	}
	return trouves
}

// deposer retrouve les éléments glissés dans les dossiers ouverts à l'écran, puis les partage.
func (m *Moteur) deposer(ds []depot) error {
	if len(ds) == 0 {
		return errors.New("rien à partager")
	}
	lieux := fenetresExplorateur()
	for _, d := range dossiersPerso() {
		lieux = append(lieux, d.Chemin)
	}
	if b := os.Getenv("OneDrive"); b != "" {
		lieux = append(lieux, filepath.Join(b, "Desktop"), filepath.Join(b, "Bureau"), filepath.Join(b, "Documents"))
	}
	m.mu.Lock()
	lieux = append(lieux, m.cfg.Reception)
	for _, p := range m.partages {
		lieux = append(lieux, p.Chemin, filepath.Dir(p.Chemin))
	}
	m.mu.Unlock()
	trouves := []string{}
	for _, l := range lieux {
		if !filepath.IsAbs(l) || slices.Contains(trouves, filepath.Clean(l)) {
			continue
		}
		if !slices.ContainsFunc(ds, func(d depot) bool { return !d.dans(l) }) {
			trouves = append(trouves, filepath.Clean(l))
		}
	}
	if len(trouves) == 0 && !estWindows { // Linux ne dit pas quels dossiers sont ouverts : on cherche
		trouves = chercherDepot(ds, 3*time.Second)
	}
	// Deux endroits possibles : on ne devine pas, partager le mauvais dossier serait pire.
	if len(trouves) != 1 {
		return errDepot
	}
	if len(ds) == 1 && ds[0].Dossier {
		_, err := m.partager(filepath.Join(trouves[0], ds[0].Nom), nil, dureeDepot)
		return err
	}
	noms := []string{}
	for _, d := range ds {
		noms = append(noms, d.Nom)
	}
	_, err := m.partager(trouves[0], noms, dureeDepot)
	return err
}
