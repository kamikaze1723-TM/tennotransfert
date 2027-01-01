package main

import (
	"bytes"
	_ "embed"
	"fmt"
	"image"
	"image/png"
	"os"
	"sync/atomic"

	"github.com/godbus/dbus/v5"
)

// Icône près de l'horloge, selon le protocole StatusNotifierItem (KDE, Xfce,
// Cinnamon, Ubuntu...). Sans barre compatible, l'application marche pareil : on la
// rouvre depuis le menu.

//go:embed icone/tennotransfert.png
var iconePNG []byte

const (
	ifIcone = "org.kde.StatusNotifierItem"
	ifMenu  = "com.canonical.dbusmenu"
	veilleI = "org.kde.StatusNotifierWatcher"
)

var iconeVisible atomic.Bool

type pixmap struct {
	L, H int32
	ARGB []byte
}
type infobulle struct {
	Icone  string
	Images []pixmap
	Titre  string
	Texte  string
}
type ligneMenu struct {
	ID      int32
	Props   map[string]dbus.Variant
	Enfants []dbus.Variant
}

func reduire(src image.Image, n int) pixmap {
	b := src.Bounds()
	p := pixmap{int32(n), int32(n), make([]byte, 0, n*n*4)}
	for y := range n {
		for x := range n {
			var r, g, bl, a, nb uint64
			for sy := y * b.Dy() / n; sy < (y+1)*b.Dy()/n; sy++ {
				for sx := x * b.Dx() / n; sx < (x+1)*b.Dx()/n; sx++ {
					cr, cg, cb, ca := src.At(b.Min.X+sx, b.Min.Y+sy).RGBA()
					r, g, bl, a, nb = r+uint64(cr), g+uint64(cg), bl+uint64(cb), a+uint64(ca), nb+1
				}
			}
			al := max(a, 1)
			p.ARGB = append(p.ARGB, byte(a/nb>>8), byte(r*255/al), byte(g*255/al), byte(bl*255/al))
		}
	}
	return p
}

// proprietes répond à org.freedesktop.DBus.Properties.
type proprietes map[string]map[string]dbus.Variant

func (p proprietes) Get(i, n string) (dbus.Variant, *dbus.Error) {
	if v, ok := p[i][n]; ok {
		return v, nil
	}
	return dbus.Variant{}, dbus.NewError("org.freedesktop.DBus.Error.UnknownProperty", []any{n})
}
func (p proprietes) GetAll(i string) (map[string]dbus.Variant, *dbus.Error) {
	if v, ok := p[i]; ok {
		return v, nil
	}
	return map[string]dbus.Variant{}, nil
}
func (p proprietes) Set(string, string, dbus.Variant) *dbus.Error {
	return dbus.NewError("org.freedesktop.DBus.Error.PropertyReadOnly", nil)
}

type objetIcone struct{ ouvrir func() }

func (o objetIcone) Activate(int32, int32) *dbus.Error          { go o.ouvrir(); return nil }
func (o objetIcone) SecondaryActivate(int32, int32) *dbus.Error { go o.ouvrir(); return nil }
func (o objetIcone) ContextMenu(int32, int32) *dbus.Error       { return nil }
func (o objetIcone) Scroll(int32, string) *dbus.Error           { return nil }

type objetMenu struct{ actions map[int32]func() }

func propsMenu(id int32) map[string]dbus.Variant {
	v := dbus.MakeVariant
	switch id {
	case 0:
		return map[string]dbus.Variant{"children-display": v("submenu")}
	case 1:
		return map[string]dbus.Variant{"label": v("Ouvrir TennoTransfert"), "enabled": v(true), "visible": v(true)}
	case 2:
		return map[string]dbus.Variant{"type": v("separator"), "visible": v(true)}
	case 3:
		return map[string]dbus.Variant{"label": v("Quitter et arrêter les transferts"), "enabled": v(true), "visible": v(true)}
	}
	return map[string]dbus.Variant{}
}

func (o objetMenu) GetLayout(parent, profondeur int32, _ []string) (uint32, ligneMenu, *dbus.Error) {
	l := ligneMenu{parent, propsMenu(parent), []dbus.Variant{}}
	if parent == 0 && profondeur != 0 {
		for id := range int32(3) {
			l.Enfants = append(l.Enfants, dbus.MakeVariant(ligneMenu{id + 1, propsMenu(id + 1), []dbus.Variant{}}))
		}
	}
	return 1, l, nil
}

type propsLigne struct {
	ID    int32
	Props map[string]dbus.Variant
}

func (o objetMenu) GetGroupProperties(ids []int32, _ []string) ([]propsLigne, *dbus.Error) {
	if len(ids) == 0 {
		ids = []int32{0, 1, 2, 3}
	}
	l := []propsLigne{}
	for _, id := range ids {
		l = append(l, propsLigne{id, propsMenu(id)})
	}
	return l, nil
}
func (o objetMenu) GetProperty(id int32, n string) (dbus.Variant, *dbus.Error) {
	if v, ok := propsMenu(id)[n]; ok {
		return v, nil
	}
	return dbus.MakeVariant(""), nil
}
func (o objetMenu) Event(id int32, quoi string, _ dbus.Variant, _ uint32) *dbus.Error {
	if f := o.actions[id]; f != nil && quoi == "clicked" {
		go f()
	}
	return nil
}

type evenement struct {
	ID    int32
	Quoi  string
	Data  dbus.Variant
	Heure uint32
}

func (o objetMenu) EventGroup(l []evenement) ([]int32, *dbus.Error) {
	for _, e := range l {
		o.Event(e.ID, e.Quoi, e.Data, e.Heure)
	}
	return []int32{}, nil
}
func (o objetMenu) AboutToShow(int32) (bool, *dbus.Error) { return false, nil }
func (o objetMenu) AboutToShowGroup([]int32) ([]int32, []int32, *dbus.Error) {
	return []int32{}, []int32{}, nil
}

func fermerIcone() {}

func iconeAffichee() bool { return iconeVisible.Load() }

const introIcone = `<node><interface name="` + ifIcone + `"><property name="Category" type="s" access="read"/><property name="Id" type="s" access="read"/><property name="Title" type="s" access="read"/><property name="Status" type="s" access="read"/><property name="IconName" type="s" access="read"/><property name="IconPixmap" type="a(iiay)" access="read"/><property name="ToolTip" type="(sa(iiay)ss)" access="read"/><property name="ItemIsMenu" type="b" access="read"/><property name="Menu" type="o" access="read"/><method name="Activate"><arg type="i" direction="in"/><arg type="i" direction="in"/></method><method name="SecondaryActivate"><arg type="i" direction="in"/><arg type="i" direction="in"/></method><method name="ContextMenu"><arg type="i" direction="in"/><arg type="i" direction="in"/></method><method name="Scroll"><arg type="i" direction="in"/><arg type="s" direction="in"/></method></interface></node>`

const introMenu = `<node><interface name="` + ifMenu + `"><property name="Version" type="u" access="read"/><property name="TextDirection" type="s" access="read"/><property name="Status" type="s" access="read"/><property name="IconThemePath" type="as" access="read"/><method name="GetLayout"><arg type="i" direction="in"/><arg type="i" direction="in"/><arg type="as" direction="in"/><arg type="u" direction="out"/><arg type="(ia{sv}av)" direction="out"/></method><method name="GetGroupProperties"><arg type="ai" direction="in"/><arg type="as" direction="in"/><arg type="a(ia{sv})" direction="out"/></method><method name="GetProperty"><arg type="i" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/></method><method name="Event"><arg type="i" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="in"/><arg type="u" direction="in"/></method><method name="EventGroup"><arg type="a(isvu)" direction="in"/><arg type="ai" direction="out"/></method><method name="AboutToShow"><arg type="i" direction="in"/><arg type="b" direction="out"/></method><method name="AboutToShowGroup"><arg type="ai" direction="in"/><arg type="ai" direction="out"/><arg type="ai" direction="out"/></method></interface></node>`

type introspection string

func (i introspection) Introspect() (string, *dbus.Error) { return string(i), nil }

// boucleIcone ne bloque pas sous Linux : bureau() attend la fin lui-même.
func boucleIcone(ouvrir, quitter func()) {
	c := busSession()
	if c == nil {
		return
	}
	src, err := png.Decode(bytes.NewReader(iconePNG))
	if err != nil {
		return
	}
	images := []pixmap{}
	for _, n := range []int{22, 32, 64} {
		images = append(images, reduire(src, n))
	}
	nomIcone := "" // l'image jointe suffit quand l'icône n'est pas installée
	for _, p := range []string{"/usr/share/icons", dossierXDG("XDG_DATA_HOME", ".local/share") + "/icons"} {
		if existe(p + "/hicolor/256x256/apps/tennotransfert.png") {
			nomIcone = "tennotransfert"
		}
	}
	v := dbus.MakeVariant
	const chemin, menu = dbus.ObjectPath("/StatusNotifierItem"), dbus.ObjectPath("/MenuBar")
	c.Export(objetIcone{ouvrir}, chemin, ifIcone)
	c.Export(proprietes{ifIcone: {"Category": v("ApplicationStatus"), "Id": v("tennotransfert"), "Title": v("TennoTransfert"), "Status": v("Active"),
		"WindowId": v(int32(0)), "IconName": v(nomIcone), "IconPixmap": v(images), "OverlayIconName": v(""), "OverlayIconPixmap": v([]pixmap{}),
		"AttentionIconName": v(""), "AttentionIconPixmap": v([]pixmap{}), "AttentionMovieName": v(""), "IconThemePath": v(""),
		"ToolTip": v(infobulle{nomIcone, []pixmap{}, "TennoTransfert", ""}), "ItemIsMenu": v(false), "Menu": v(menu)}}, chemin, "org.freedesktop.DBus.Properties")
	c.Export(introspection(introIcone), chemin, "org.freedesktop.DBus.Introspectable")
	c.Export(objetMenu{map[int32]func(){1: ouvrir, 3: quitter}}, menu, ifMenu)
	c.Export(proprietes{ifMenu: {"Version": v(uint32(3)), "TextDirection": v("ltr"), "Status": v("normal"), "IconThemePath": v([]string{})}}, menu, "org.freedesktop.DBus.Properties")
	c.Export(introspection(introMenu), menu, "org.freedesktop.DBus.Introspectable")

	nom := fmt.Sprintf("org.kde.StatusNotifierItem-%d-1", os.Getpid())
	if r, err := c.RequestName(nom, dbus.NameFlagDoNotQueue); err != nil || r != dbus.RequestNameReplyPrimaryOwner {
		return
	}
	inscrire := func() {
		iconeVisible.Store(c.Object(veilleI, "/StatusNotifierWatcher").Call(veilleI+".RegisterStatusNotifierItem", 0, nom).Err == nil)
	}
	// La barre peut démarrer après nous, ou redémarrer.
	c.AddMatchSignal(dbus.WithMatchInterface("org.freedesktop.DBus"), dbus.WithMatchMember("NameOwnerChanged"), dbus.WithMatchArg(0, veilleI))
	s := make(chan *dbus.Signal, 8)
	c.Signal(s)
	inscrire()
	go func() {
		for x := range s {
			if x.Name != "org.freedesktop.DBus.NameOwnerChanged" || len(x.Body) != 3 || x.Body[0] != veilleI {
				continue
			}
			if x.Body[2] == "" {
				iconeVisible.Store(false)
			} else {
				inscrire()
			}
		}
	}()
}
