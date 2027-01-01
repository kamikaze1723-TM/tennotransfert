//go:build linux

package main

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/godbus/dbus/v5"
)

const estWindows = false

func oublierAncienNom()             {}
func marquerWeb(string)             {}
func fenetresExplorateur() []string { return filepath.SplitList(os.Getenv("TENNO_ESSAI_EXPLORATEUR")) }

func erreurFatale(s string) {
	fmt.Fprintln(os.Stderr, "ERREUR :", s)
	if os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" {
		notifier("TennoTransfert ne peut pas démarrer", s)
	}
}

// ---- Fichiers .desktop ----

func dossierXDG(variable, defaut string) string {
	if d := os.Getenv(variable); filepath.IsAbs(d) {
		return d
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, defaut)
}

// programme : le fichier à relancer. Dans une AppImage, os.Executable donne un
// dossier temporaire ; c'est le fichier .AppImage lui-même qu'il faut retenir.
func programme() (string, error) {
	if p := os.Getenv("APPIMAGE"); filepath.IsAbs(p) && existe(p) {
		return p, nil
	}
	return os.Executable()
}

// citer protège un chemin pour la ligne Exec d'un fichier .desktop.
func citer(s string) string {
	if !strings.ContainsFunc(s, func(c rune) bool {
		return c < 0x80 && !strings.ContainsRune("/._-+@", c) && !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z')
	}) {
		return s // certains bureaux légers ne comprennent pas les guillemets
	}
	s = strings.NewReplacer(`\`, `\\\\`, `"`, `\\"`, "`", "\\\\`", `$`, `\\$`, `%`, `%%`).Replace(s)
	return `"` + s + `"`
}

func ecrireBureau(p, contenu string) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(contenu), 0o644)
}

func retirer(p string) error {
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func demarrageAuto(actif bool) error {
	p := filepath.Join(dossierXDG("XDG_CONFIG_HOME", ".config"), "autostart", "tennotransfert.desktop")
	if !actif {
		return retirer(p)
	}
	exe, err := programme()
	if err != nil {
		return err
	}
	return ecrireBureau(p, "[Desktop Entry]\nType=Application\nName=TennoTransfert\nComment=Garde les partages actifs en tâche de fond\nExec="+
		citer(exe)+" --fond\nIcon=tennotransfert\nTerminal=false\nX-GNOME-Autostart-enabled=true\n")
}

func enregistrerProtocole(actif bool) error {
	const nom = "tennotransfert.desktop"
	dir := filepath.Join(dossierXDG("XDG_DATA_HOME", ".local/share"), "applications")
	p := filepath.Join(dir, nom)
	if !actif {
		return retirer(p)
	}
	exe, err := programme()
	if err != nil {
		return err
	}
	if err := ecrireBureau(p, "[Desktop Entry]\nType=Application\nName=TennoTransfert\nExec="+citer(exe)+
		" %u\nIcon=tennotransfert\nTerminal=false\nCategories=Network;FileTransfer;P2P;\nStartupWMClass=TennoTransfert\nMimeType=x-scheme-handler/tennotransfert;\n"); err != nil {
		return err
	}
	// L'entrée sert aussi à retrouver l'application dans le menu : il lui faut son icône.
	ic := filepath.Join(filepath.Dir(dir), "icons/hicolor/256x256/apps/tennotransfert.png")
	if os.MkdirAll(filepath.Dir(ic), 0o755) == nil {
		os.WriteFile(ic, iconePNG, 0o644)
	}
	exec.Command("update-desktop-database", dir).Run() // facultatif, absent de certains bureaux
	if x, err := exec.LookPath("xdg-mime"); err == nil {
		return exec.Command(x, "default", nom, "x-scheme-handler/tennotransfert").Run()
	}
	return nil
}

// ---- Dossiers ----

// dossiersPerso lit les noms choisis par l'utilisateur (« Téléchargements », « Bureau »...).
func dossiersPerso() (l []entree) {
	h, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	m := map[string]string{"DESKTOP": "Desktop", "DOWNLOAD": "Downloads", "DOCUMENTS": "Documents", "VIDEOS": "Videos"}
	if f, err := os.Open(filepath.Join(dossierXDG("XDG_CONFIG_HOME", ".config"), "user-dirs.dirs")); err == nil {
		defer f.Close()
		for s := bufio.NewScanner(f); s.Scan(); {
			k, v, ok := strings.Cut(strings.TrimSpace(s.Text()), "=")
			k, ok2 := strings.CutPrefix(k, "XDG_")
			k, ok3 := strings.CutSuffix(k, "_DIR")
			if _, connu := m[k]; ok && ok2 && ok3 && connu {
				m[k] = strings.Replace(strings.Trim(v, `"`), "$HOME", h, 1)
			}
		}
	}
	for _, x := range [][2]string{{"DESKTOP", "Bureau"}, {"DOWNLOAD", "Téléchargements"}, {"DOCUMENTS", "Documents"}, {"VIDEOS", "Vidéos"}} {
		p := m[x[0]]
		if !filepath.IsAbs(p) {
			p = filepath.Join(h, p)
		}
		if i, err := os.Stat(p); err == nil && i.IsDir() && filepath.Clean(p) != filepath.Clean(h) {
			l = append(l, entree{x[1], filepath.Clean(p)})
		}
	}
	return
}

// lecteurs : la racine, puis les disques et clés USB montés.
func lecteurs() []string {
	l := []string{"/"}
	u := os.Getenv("USER")
	for _, d := range []string{filepath.Join("/media", u), filepath.Join("/run/media", u), "/mnt"} {
		es, _ := os.ReadDir(d)
		for _, e := range es {
			if e.IsDir() && u != "" {
				l = append(l, filepath.Join(d, e.Name()))
			}
		}
	}
	return l
}

func espaceLibre(p string) (int64, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(p, &s); err != nil {
		return 0, err
	}
	return int64(s.Bavail) * int64(s.Bsize), nil
}

func vitesseCarte(ip net.IP) int {
	i := interfaceDe(ip)
	if i == nil {
		return 0
	}
	b, _ := os.ReadFile("/sys/class/net/" + i.Name + "/speed")
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return max(0, n)
}

// ---- Fenêtre ----

func lancer(nom string, args ...string) error {
	c := exec.Command(nom, args...)
	if err := c.Start(); err != nil {
		return err
	}
	go c.Wait()
	return nil
}

func ouvrirDossier(p string) error { return lancer("xdg-open", p) }

func existe(p string) bool { _, err := os.Stat(p); return err == nil }

// ouvrirFenetre affiche l'interface sans barre d'adresse si un navigateur de la
// famille Chrome est là, sinon dans un onglet du navigateur habituel.
func ouvrirFenetre(url, dir string) error {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		fmt.Println("Interface :", url)
		return nil
	}
	app := []string{"--app=" + url, "--window-size=1080,780", "--no-first-run", "--no-default-browser-check"}
	for _, n := range []string{"google-chrome-stable", "google-chrome", "chromium", "chromium-browser", "microsoft-edge-stable", "microsoft-edge", "brave-browser", "vivaldi-stable"} {
		p, err := exec.LookPath(n)
		if err != nil {
			continue
		}
		args := app
		// Une version Snap n'a pas le droit de lire nos réglages : elle garde son profil.
		if !strings.HasPrefix(p, "/snap/") && !(strings.HasPrefix(n, "chromium") && existe("/snap/bin/chromium")) {
			args = append(args[:len(args):len(args)], "--user-data-dir="+filepath.Join(dir, "fenetre"), "--class=TennoTransfert", "--disable-sync")
		}
		if lancer(p, args...) == nil {
			return nil
		}
	}
	h, _ := os.UserHomeDir()
	for _, n := range []string{"com.google.Chrome", "org.chromium.Chromium", "com.microsoft.Edge", "com.brave.Browser"} {
		if existe("/var/lib/flatpak/app/"+n) || existe(filepath.Join(h, ".local/share/flatpak/app", n)) {
			if lancer("flatpak", append([]string{"run", n}, app...)...) == nil {
				return nil
			}
		}
	}
	if lancer("xdg-open", url) != nil {
		return errors.New("aucun navigateur trouvé pour afficher l'interface")
	}
	return nil
}

// ---- D-Bus : notifications et anti-veille ----

var busSession = sync.OnceValue(func() *dbus.Conn {
	c, err := dbus.ConnectSessionBus()
	if err != nil {
		return nil
	}
	return c
})

func notifier(titre, texte string) {
	c := busSession()
	if c == nil {
		return
	}
	// Le texte accepte un peu de HTML : on neutralise les noms de dossiers.
	texte = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(texte)
	c.Object("org.freedesktop.Notifications", "/org/freedesktop/Notifications").Call("org.freedesktop.Notifications.Notify", 0,
		"TennoTransfert", uint32(0), "tennotransfert", titre, texte, []string{}, map[string]dbus.Variant{"desktop-entry": dbus.MakeVariant("tennotransfert")}, int32(-1))
}

var verrouVeille *os.File // seul mesurer() y touche

func antiVeille(actif bool) {
	if verrouVeille != nil {
		verrouVeille.Close()
		verrouVeille = nil
	}
	if !actif {
		return
	}
	c, err := dbus.ConnectSystemBus()
	if err != nil {
		return
	}
	defer c.Close()
	var fd dbus.UnixFD
	if c.Object("org.freedesktop.login1", "/org/freedesktop/login1").Call("org.freedesktop.login1.Manager.Inhibit", 0,
		"sleep:idle", "TennoTransfert", "Transfert en cours", "block").Store(&fd) == nil {
		verrouVeille = os.NewFile(uintptr(fd), "veille") // la veille est permise dès que ce fichier est fermé
	}
}
