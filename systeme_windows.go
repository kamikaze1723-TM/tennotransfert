package main

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

const estWindows = true

func iconeAffichee() bool { return true }

func dossiersPerso() (l []entree) {
	h, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	for _, d := range [][2]string{{"Desktop", "Bureau"}, {"Downloads", "Téléchargements"}, {"Documents", "Documents"}, {"Videos", "Vidéos"}} {
		if i, err := os.Stat(filepath.Join(h, d[0])); err == nil && i.IsDir() {
			l = append(l, entree{d[1], filepath.Join(h, d[0])})
		}
	}
	return
}

func annuaire() error { return errors.New("l'annuaire se lance sur un serveur Linux") }

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	user32   = syscall.NewLazyDLL("user32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")

	pDiskFree     = kernel32.NewProc("GetDiskFreeSpaceExW")
	pExecState    = kernel32.NewProc("SetThreadExecutionState")
	pDrives       = kernel32.NewProc("GetLogicalDrives")
	pModule       = kernel32.NewProc("GetModuleHandleW")
	pMessageBox   = user32.NewProc("MessageBoxW")
	pRegClass     = user32.NewProc("RegisterClassExW")
	pCreate       = user32.NewProc("CreateWindowExW")
	pDefProc      = user32.NewProc("DefWindowProcW")
	pGetMessage   = user32.NewProc("GetMessageW")
	pTranslate    = user32.NewProc("TranslateMessage")
	pDispatch     = user32.NewProc("DispatchMessageW")
	pPost         = user32.NewProc("PostMessageW")
	pPostQuit     = user32.NewProc("PostQuitMessage")
	pLoadIcon     = user32.NewProc("LoadIconW")
	pRegMessage   = user32.NewProc("RegisterWindowMessageW")
	pCreateMenu   = user32.NewProc("CreatePopupMenu")
	pAppendMenu   = user32.NewProc("AppendMenuW")
	pTrackMenu    = user32.NewProc("TrackPopupMenu")
	pDestroyMenu  = user32.NewProc("DestroyMenu")
	pForeground   = user32.NewProc("SetForegroundWindow")
	pFind         = user32.NewProc("FindWindowW")
	pShow         = user32.NewProc("ShowWindow")
	pCursor       = user32.NewProc("GetCursorPos")
	pNotifyIcon   = shell32.NewProc("Shell_NotifyIconW")
	pShellExecute = shell32.NewProc("ShellExecuteW")
)

func u16(s string) *uint16 {
	p, err := syscall.UTF16PtrFromString(strings.ReplaceAll(s, "\x00", ""))
	if err != nil {
		p, _ = syscall.UTF16PtrFromString("?")
	}
	return p
}

func erreurFatale(s string) {
	pMessageBox.Call(0, uintptr(unsafe.Pointer(u16(s))), uintptr(unsafe.Pointer(u16("TennoTransfert"))), 0x10)
}

func cache(nom string, args ...string) *exec.Cmd {
	c := exec.Command(nom, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return c
}

func reg(args ...string) error {
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "reg.exe")
	if out, err := cache(exe, args...).CombinedOutput(); err != nil {
		return errors.New(strings.TrimSpace(string(out)) + " " + err.Error())
	}
	return nil
}

const cleRun = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`

func demarrageAuto(actif bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if !actif {
		reg("delete", cleRun, "/v", "TennoTransfert", "/f") // absent : rien à faire
		return nil
	}
	return reg("add", cleRun, "/v", "TennoTransfert", "/t", "REG_SZ", "/d", `"`+exe+`" --fond`, "/f")
}

// oublierAncienNom retire ce que l'application avait inscrit quand elle s'appelait Partage.
func oublierAncienNom() {
	reg("delete", cleRun, "/v", "Partage", "/f")
	reg("delete", `HKCU\Software\Classes\partage`, "/f")
}

// fenetresExplorateur rend les dossiers ouverts dans l'Explorateur de fichiers.
func fenetresExplorateur() (l []string) {
	exe := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	const script = `[Console]::OutputEncoding=[Text.Encoding]::UTF8; (New-Object -ComObject Shell.Application).Windows() | ForEach-Object { try { $_.Document.Folder.Self.Path } catch {} }`
	out, err := cache(exe, "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		return nil
	}
	for _, s := range strings.Split(string(out), "\n") {
		if s = strings.TrimSpace(s); filepath.IsAbs(s) {
			l = append(l, s)
		}
	}
	return
}

func enregistrerProtocole(actif bool) error {
	const k = `HKCU\Software\Classes\tennotransfert`
	if !actif {
		reg("delete", k, "/f")
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := reg("add", k, "/ve", "/d", "URL:TennoTransfert", "/f"); err != nil {
		return err
	}
	if err := reg("add", k, "/v", "URL Protocol", "/d", "", "/f"); err != nil {
		return err
	}
	return reg("add", k+`\shell\open\command`, "/ve", "/d", `"`+exe+`" "%1"`, "/f")
}

// L'état anti-veille est lié au thread : un seul s'en occupe.
var veille = sync.OnceValue(func() chan bool {
	c := make(chan bool, 4)
	go func() {
		runtime.LockOSThread()
		for actif := range c {
			f := uintptr(0x80000000) // ES_CONTINUOUS
			if actif {
				f |= 1 // ES_SYSTEM_REQUIRED
			}
			pExecState.Call(f)
		}
	}()
	return c
})

func antiVeille(actif bool) { veille() <- actif }

func espaceLibre(p string) (int64, error) {
	var libre uint64
	r, _, err := pDiskFree.Call(uintptr(unsafe.Pointer(u16(p))), uintptr(unsafe.Pointer(&libre)), 0, 0)
	if r == 0 {
		return 0, err
	}
	return int64(libre), nil
}

func lecteurs() (l []string) {
	m, _, _ := pDrives.Call()
	for i := range 26 {
		if m&(1<<i) != 0 {
			l = append(l, string(rune('A'+i))+`:\`)
		}
	}
	return
}

func vitesseCarte(ip net.IP) int {
	i := interfaceDe(ip)
	if i == nil {
		return 0
	}
	l := syscall.MibIfRow{Index: uint32(i.Index)}
	if syscall.GetIfEntry(&l) != nil {
		return 0
	}
	return int(l.Speed / 1000000) // plafonne à 4294 : au-delà, Windows ne dit pas plus ici
}

// marquerWeb dit à Windows que le fichier vient d'Internet : SmartScreen et le
// mode protégé d'Office s'appliquent, comme après un téléchargement du navigateur.
func marquerWeb(p string) {
	os.WriteFile(p+":Zone.Identifier", []byte("[ZoneTransfer]\r\nZoneId=3\r\n"), 0o644)
}

func ouvrirDossier(p string) error {
	return exec.Command(filepath.Join(os.Getenv("SystemRoot"), "explorer.exe"), p).Start()
}

// ouvrirFenetre affiche l'interface dans une fenêtre sans barre d'adresse.
func ouvrirFenetre(url, dir string) error {
	// Déjà affichée : on la ramène devant. La classe évite de prendre un dossier nommé « Partage ».
	if h, _, _ := pFind.Call(uintptr(unsafe.Pointer(u16("Chrome_WidgetWin_1"))), uintptr(unsafe.Pointer(u16("TennoTransfert")))); h != 0 {
		pShow.Call(h, 9)
		pForeground.Call(h)
		return nil
	}
	for _, n := range []string{`Microsoft\Edge\Application\msedge.exe`, `Google\Chrome\Application\chrome.exe`, `BraveSoftware\Brave-Browser\Application\brave.exe`} {
		for _, b := range []string{"ProgramFiles(x86)", "ProgramFiles", "LocalAppData"} {
			p := filepath.Join(os.Getenv(b), n)
			if _, err := os.Stat(p); err != nil {
				continue
			}
			c := exec.Command(p, "--app="+url, "--user-data-dir="+filepath.Join(dir, "fenetre"), "--window-size=1080,780", "--no-first-run", "--no-default-browser-check", "--disable-sync")
			if c.Start() == nil {
				go c.Wait()
				return nil
			}
		}
	}
	r, _, _ := pShellExecute.Call(0, uintptr(unsafe.Pointer(u16("open"))), uintptr(unsafe.Pointer(u16(url))), 0, 0, 1)
	if r <= 32 {
		return errors.New("aucun navigateur trouvé pour afficher l'interface")
	}
	return nil
}

// ---- Icône près de l'horloge ----

type wndClass struct {
	Size, Style                  uint32
	Proc                         uintptr
	ClsExtra, WndExtra           int32
	Instance, Icon, Cursor, Fond syscall.Handle
	Menu, Nom                    *uint16
	IconSm                       syscall.Handle
}
type point struct{ X, Y int32 }
type msg struct {
	Hwnd    syscall.Handle
	Message uint32
	W, L    uintptr
	Time    uint32
	Pt      point
	_       uint32
}
type notifyIcon struct {
	Size            uint32
	Hwnd            syscall.Handle
	ID, Flags, Rapp uint32
	Icon            syscall.Handle
	Tip             [128]uint16
	State, Mask     uint32
	Info            [256]uint16
	Version         uint32
	Titre           [64]uint16
	InfoFlags       uint32
	Guid            [16]byte
	Balloon         syscall.Handle
}

const (
	msgIcone  = 0x8001
	msgFermer = 0x8002
)

var (
	fenetreIcone atomic.Uintptr
	icone        syscall.Handle
)

func copier(d []uint16, s string) {
	u, err := syscall.UTF16FromString(strings.ReplaceAll(s, "\x00", ""))
	if err != nil {
		return
	}
	if len(u) > len(d) {
		u = u[:len(d)]
		u[len(d)-1] = 0
	}
	copy(d, u)
}

func iconeAction(action uintptr, titre, texte string) {
	h := fenetreIcone.Load()
	if h == 0 {
		return
	}
	n := notifyIcon{Hwnd: syscall.Handle(h), ID: 1, Flags: 1 | 2 | 4, Rapp: msgIcone, Icon: icone}
	n.Size = uint32(unsafe.Sizeof(n))
	copier(n.Tip[:], "TennoTransfert")
	if texte != "" {
		n.Flags |= 0x10
		n.InfoFlags = 1
		copier(n.Titre[:], titre)
		copier(n.Info[:], texte)
	}
	pNotifyIcon.Call(action, uintptr(unsafe.Pointer(&n)))
}

func notifier(titre, texte string) { iconeAction(1, titre, texte) }

func fermerIcone() {
	if h := fenetreIcone.Load(); h != 0 {
		pPost.Call(h, msgFermer, 0, 0)
	}
}

func boucleIcone(ouvrir, quitter func()) {
	runtime.LockOSThread()
	inst, _, _ := pModule.Call(0)
	ic, _, _ := pLoadIcon.Call(inst, 1)
	if ic == 0 {
		ic, _, _ = pLoadIcon.Call(0, 32512)
	}
	icone = syscall.Handle(ic)
	recree, _, _ := pRegMessage.Call(uintptr(unsafe.Pointer(u16("TaskbarCreated")))) // l'Explorateur a redémarré

	proc := syscall.NewCallback(func(h syscall.Handle, m uint32, w, l uintptr) uintptr {
		switch {
		case m == msgIcone && uint32(l) == 0x0202: // clic
			go ouvrir()
			return 0
		case m == msgIcone && uint32(l) == 0x0205: // clic droit
			menu, _, _ := pCreateMenu.Call()
			pAppendMenu.Call(menu, 0, 1, uintptr(unsafe.Pointer(u16("Ouvrir TennoTransfert"))))
			pAppendMenu.Call(menu, 0x800, 0, 0)
			pAppendMenu.Call(menu, 0, 2, uintptr(unsafe.Pointer(u16("Quitter et arrêter les transferts"))))
			var p point
			pCursor.Call(uintptr(unsafe.Pointer(&p)))
			pForeground.Call(uintptr(h))
			c, _, _ := pTrackMenu.Call(menu, 0x100|0x2, uintptr(p.X), uintptr(p.Y), 0, uintptr(h), 0)
			pDestroyMenu.Call(menu)
			if c == 1 {
				go ouvrir()
			} else if c == 2 {
				go quitter()
			}
			return 0
		case m == msgFermer:
			iconeAction(2, "", "")
			pPostQuit.Call(0)
			return 0
		case m == 0x16 && w != 0: // Windows se ferme : on note où en sont les réceptions
			quitter()
			return 0
		case recree != 0 && m == uint32(recree):
			iconeAction(0, "", "")
			return 0
		}
		r, _, _ := pDefProc.Call(uintptr(h), uintptr(m), w, l)
		return r
	})
	nom := u16("TennoTransfertIcone")
	c := wndClass{Proc: proc, Instance: syscall.Handle(inst), Nom: nom}
	c.Size = uint32(unsafe.Sizeof(c))
	pRegClass.Call(uintptr(unsafe.Pointer(&c)))
	h, _, _ := pCreate.Call(0, uintptr(unsafe.Pointer(nom)), uintptr(unsafe.Pointer(nom)), 0, 0, 0, 0, 0, 0, 0, inst, 0)
	if h == 0 {
		return
	}
	fenetreIcone.Store(h)
	iconeAction(0, "", "")
	var x msg
	for {
		r, _, _ := pGetMessage.Call(uintptr(unsafe.Pointer(&x)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		pTranslate.Call(uintptr(unsafe.Pointer(&x)))
		pDispatch.Call(uintptr(unsafe.Pointer(&x)))
	}
}
