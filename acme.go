//go:build !windows

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Client ACME (RFC 8555) réduit au nécessaire : obtenir un certificat en
// prouvant, par un enregistrement DNS, que l'on contrôle la zone.
type acme struct {
	annuaire string // adresse du service, par exemple Let's Encrypt
	contact  string
	web      *http.Client
	cle      *ecdsa.PrivateKey

	mu     sync.Mutex
	nonces []string
	urls   struct{ NewNonce, NewAccount, NewOrder string }
	compte string
}

var b64 = base64.RawURLEncoding.EncodeToString

func nouvelACME(dir, annuaire, contact string, web *http.Client) (*acme, error) {
	p := filepath.Join(dir, "acme.pem")
	a := &acme{annuaire: annuaire, contact: contact, web: web}
	if b, err := os.ReadFile(p); err == nil {
		if d, _ := pem.Decode(b); d != nil {
			if k, err := x509.ParseECPrivateKey(d.Bytes); err == nil {
				a.cle = k
				return a, nil
			}
		}
		return nil, fmt.Errorf("clé illisible : %s", p)
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	b, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, err
	}
	a.cle = k
	return a, ecrireAtomique(p, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: b}))
}

func (a *acme) jwk() string {
	p, _ := a.cle.PublicKey.Bytes() // 0x04 || X || Y
	return fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, b64(p[1:33]), b64(p[33:]))
}

func (a *acme) nonce(ctx context.Context) (string, error) {
	a.mu.Lock()
	if n := len(a.nonces); n > 0 {
		x := a.nonces[n-1]
		a.nonces = a.nonces[:n-1]
		a.mu.Unlock()
		return x, nil
	}
	a.mu.Unlock()
	req, err := http.NewRequestWithContext(ctx, "HEAD", a.urls.NewNonce, nil)
	if err != nil {
		return "", err
	}
	r, err := a.web.Do(req)
	if err != nil {
		return "", err
	}
	r.Body.Close()
	if n := r.Header.Get("Replay-Nonce"); n != "" {
		return n, nil
	}
	return "", errors.New("pas de nonce")
}

// envoyer signe et envoie. charge nil = simple lecture (« POST-as-GET »).
func (a *acme) envoyer(ctx context.Context, url string, charge any) (http.Header, []byte, error) {
	corps := []byte{}
	if charge != nil {
		var err error
		if corps, err = json.Marshal(charge); err != nil {
			return nil, nil, err
		}
	}
	for essai := 0; ; essai++ {
		n, err := a.nonce(ctx)
		if err != nil {
			return nil, nil, err
		}
		qui := `"jwk":` + a.jwk()
		if a.compte != "" {
			qui = fmt.Sprintf(`"kid":%q`, a.compte)
		}
		prot := b64(fmt.Appendf(nil, `{"alg":"ES256",%s,"nonce":%q,"url":%q}`, qui, n, url))
		h := sha256.Sum256([]byte(prot + "." + b64(corps)))
		r, s, err := ecdsa.Sign(rand.Reader, a.cle, h[:])
		if err != nil {
			return nil, nil, err
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		msg := fmt.Appendf(nil, `{"protected":"%s","payload":"%s","signature":"%s"}`, prot, b64(corps), b64(sig))
		req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(msg))
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Content-Type", "application/jose+json")
		rep, err := a.web.Do(req)
		if err != nil {
			return nil, nil, err
		}
		b, err := io.ReadAll(io.LimitReader(rep.Body, 1<<20))
		rep.Body.Close()
		if n := rep.Header.Get("Replay-Nonce"); n != "" {
			a.mu.Lock()
			a.nonces = append(a.nonces, n)
			a.mu.Unlock()
		}
		if err != nil {
			return nil, nil, err
		}
		if rep.StatusCode < 300 {
			return rep.Header, b, nil
		}
		var e struct{ Type, Detail string }
		json.Unmarshal(b, &e)
		if strings.HasSuffix(e.Type, ":badNonce") && essai < 5 {
			continue
		}
		return nil, nil, fmt.Errorf("%s (%d %s)", e.Detail, rep.StatusCode, e.Type[strings.LastIndex(e.Type, ":")+1:])
	}
}

func (a *acme) inscrire(ctx context.Context) error {
	if a.compte != "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, "GET", a.annuaire, nil)
	if err != nil {
		return err
	}
	r, err := a.web.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&a.urls); err != nil {
		return err
	}
	c := map[string]any{"termsOfServiceAgreed": true}
	if a.contact != "" {
		c["contact"] = []string{"mailto:" + a.contact}
	}
	h, _, err := a.envoyer(ctx, a.urls.NewAccount, c)
	if err != nil {
		return err
	}
	a.compte = h.Get("Location")
	return nil
}

type ordre struct {
	Status, Finalize, Certificate string
	Authorizations                []string
	Error                         struct{ Detail string }
}

// certifier obtient la chaîne de certificats pour csr. poser publie l'enregistrement TXT.
// Un seul appel à la fois.
func (a *acme) certifier(ctx context.Context, nom string, csr []byte, poser func(valeur string) (retirer func())) (string, error) {
	if err := a.inscrire(ctx); err != nil {
		return "", err
	}
	h, b, err := a.envoyer(ctx, a.urls.NewOrder, map[string]any{"identifiers": []map[string]string{{"type": "dns", "value": nom}}})
	if err != nil {
		return "", err
	}
	adresse := h.Get("Location")
	var o ordre
	if err := json.Unmarshal(b, &o); err != nil {
		return "", err
	}
	for _, u := range o.Authorizations {
		if err := a.prouver(ctx, u, poser); err != nil {
			return "", err
		}
	}
	if _, _, err := a.envoyer(ctx, o.Finalize, map[string]string{"csr": b64(csr)}); err != nil {
		return "", err
	}
	for {
		if _, b, err = a.envoyer(ctx, adresse, nil); err != nil {
			return "", err
		}
		o = ordre{}
		if err := json.Unmarshal(b, &o); err != nil {
			return "", err
		}
		switch o.Status {
		case "valid":
			_, b, err := a.envoyer(ctx, o.Certificate, nil)
			return string(b), err
		case "invalid":
			return "", errors.New("demande refusée : " + o.Error.Detail)
		}
		if err := dormir(ctx, 2*time.Second); err != nil {
			return "", err
		}
	}
}

func (a *acme) prouver(ctx context.Context, u string, poser func(string) func()) error {
	type defi struct {
		Type, URL, Token string
		Error            struct{ Detail string }
	}
	type autorisation struct {
		Status     string
		Challenges []defi
	}
	lire := func() (x autorisation, d defi, err error) {
		_, b, err := a.envoyer(ctx, u, nil)
		if err == nil {
			err = json.Unmarshal(b, &x)
		}
		for _, c := range x.Challenges {
			if c.Type == "dns-01" {
				d = c
			}
		}
		return
	}
	x, d, err := lire()
	if err != nil || x.Status == "valid" {
		return err
	}
	if d.URL == "" {
		return errors.New("preuve par DNS non proposée")
	}
	pouce := sha256.Sum256([]byte(a.jwk()))
	v := sha256.Sum256([]byte(d.Token + "." + b64(pouce[:])))
	defer poser(b64(v[:]))()
	if _, _, err := a.envoyer(ctx, d.URL, struct{}{}); err != nil {
		return err
	}
	for {
		if err := dormir(ctx, 2*time.Second); err != nil {
			return err
		}
		x, d, err := lire()
		if err != nil {
			return err
		}
		switch x.Status {
		case "valid":
			return nil
		case "pending", "processing":
		default:
			return errors.New("preuve DNS refusée : " + d.Error.Detail)
		}
	}
}
