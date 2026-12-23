package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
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

var errDepot = errors.New("Windows n'a pas indiqué où se trouve cet élément, choisis-le ici")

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

// deposer retrouve les éléments glissés dans les dossiers ouverts à l'écran, puis les partage.
func (m *Moteur) deposer(ds []depot) error {
	if len(ds) == 0 {
		return errors.New("rien à partager")
	}
	lieux := fenetresExplorateur()
	if h, err := os.UserHomeDir(); err == nil {
		for _, b := range []string{h, os.Getenv("OneDrive")} {
			for _, n := range []string{"Desktop", "Bureau", "Downloads", "Documents"} {
				if b != "" {
					lieux = append(lieux, filepath.Join(b, n))
				}
			}
		}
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
