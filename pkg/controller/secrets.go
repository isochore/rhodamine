package controller

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	corev1ac "k8s.io/client-go/applyconfigurations/core/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/api/v1alpha1"
)

// Names of the Secrets and ConfigMaps that the controller writes.
const (
	authoritySecret       = "controller-ca"
	authorityConfigMap    = "ca"
	geneveSecret          = "geneve-key"
	interceptionSecret    = "interception-ca"
	dictionarySecret      = "dictionary-epochs"
	interceptionConfigMap = "rhodamine-interception-ca"
	authorityFile         = "ca.crt"
	geneveFile            = "keys.json"
	dictionaryFile        = "epochs.json"

	interceptionResource = "interception-ca"
	fieldOwner           = client.FieldOwner("rhodamine-controller")
	managedByLabel       = "app.kubernetes.io/managed-by"
	componentLabel       = "app.kubernetes.io/component"
)

var secretNames = []string{authoritySecret, geneveSecret, interceptionSecret, dictionarySecret}

// A new CA is in the ConfigMap for authorityOverlap before it signs, so that clients
// trust it in time.
const (
	authorityLifetime = 365 * 24 * time.Hour
	authorityRotation = authorityLifetime * 2 / 3
	authorityOverlap  = authorityLifetime / 6

	leafLifetime = 24 * time.Hour
	clockSkew    = time.Minute
)

// Nodes get a new Geneve key geneveLead before its first use.
const (
	geneveRotation = 24 * time.Hour
	geneveLead     = 5 * time.Minute
	geneveGrace    = 10 * time.Minute
	geneveKeySize  = 16
)

// authority is a CA certificate and its key.
type authority struct {
	certificate     *x509.Certificate
	key             crypto.Signer
	certPEM, keyPEM []byte
}

func newAuthority(commonName string, now time.Time) (authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return authority{}, fmt.Errorf("generating the key of a CA: %w", err)
	}
	template := &x509.Certificate{
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"Rhodamine"}},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(authorityLifetime),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	return sign(template, template, key, key)
}

// sign returns a certificate for key. Its parent is template if it signs itself.
func sign(template, parent *x509.Certificate, key, parentKey crypto.Signer) (authority, error) {
	var err error
	if template.SerialNumber, err = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127)); err != nil {
		return authority{}, fmt.Errorf("generating a serial number: %w", err)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), parentKey)
	if err != nil {
		return authority{}, fmt.Errorf("signing a certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return authority{}, fmt.Errorf("encoding a private key: %w", err)
	}
	return parseAuthority(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	)
}

func parseAuthority(certPEM, keyPEM []byte) (authority, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return authority{}, err
	}
	key, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return authority{}, errors.New("the private key cannot sign")
	}
	return authority{pair.Leaf, key, certPEM, keyPEM}, nil
}

// parseAuthorities reads the CAs in a Secret, with the oldest first. The names are
// <start time>.crt and <start time>.key.
func parseAuthorities(data map[string][]byte) ([]authority, error) {
	var out []authority
	for name, certificate := range data {
		base, ok := strings.CutSuffix(name, ".crt")
		if !ok {
			continue
		}
		a, err := parseAuthority(certificate, data[base+".key"])
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", name, err)
		}
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b authority) int { return a.certificate.NotBefore.Compare(b.certificate.NotBefore) })
	return out, nil
}

func encodeAuthorities(authorities []authority) map[string][]byte {
	data := make(map[string][]byte, 2*len(authorities))
	for _, a := range authorities {
		base := strconv.FormatInt(a.certificate.NotBefore.Unix(), 10)
		data[base+".crt"], data[base+".key"] = a.certPEM, a.keyPEM
	}
	return data
}

// rotateAuthorities removes CAs that ended, and adds one if the newest is old.
func rotateAuthorities(authorities []authority, commonName string, now time.Time) ([]authority, error) {
	authorities = slices.DeleteFunc(slices.Clone(authorities), func(a authority) bool { return now.After(a.certificate.NotAfter) })
	if n := len(authorities); n > 0 && now.Before(authorities[n-1].certificate.NotBefore.Add(authorityRotation)) {
		return authorities, nil
	}
	a, err := newAuthority(commonName, now)
	if err != nil {
		return nil, err
	}
	return append(authorities, a), nil
}

// signer returns the newest CA that all clients had time to trust, or the oldest.
func signer(authorities []authority, now time.Time) authority {
	for _, a := range slices.Backward(authorities) {
		if now.After(a.certificate.NotBefore.Add(authorityOverlap)) {
			return a
		}
	}
	return authorities[0]
}

func bundle(authorities []authority) string {
	var b bytes.Buffer
	for _, a := range authorities {
		b.Write(a.certPEM)
	}
	return b.String()
}

// geneveKey is a key in the Secret for the Geneve option.
type geneveKey struct {
	Epoch     uint32    `json:"epoch"`
	Key       []byte    `json:"key"`
	NotBefore time.Time `json:"notBefore"`
}

func parseGeneveKeys(data map[string][]byte) ([]geneveKey, error) {
	if len(data[geneveFile]) == 0 {
		return nil, nil
	}
	var keys []geneveKey
	if err := json.Unmarshal(data[geneveFile], &keys); err != nil {
		return nil, fmt.Errorf("reading the Geneve keys: %w", err)
	}
	for _, k := range keys {
		if len(k.Key) != geneveKeySize {
			return nil, fmt.Errorf("the Geneve key %d has %d bytes, want %d", k.Epoch, len(k.Key), geneveKeySize)
		}
	}
	slices.SortFunc(keys, func(a, b geneveKey) int { return cmp.Compare(a.Epoch, b.Epoch) })
	return keys, nil
}

// rotateGeneveKeys adds a key before the newest one is geneveRotation old, and
// removes keys that no node accepts. The first epoch is the time in seconds. So the
// epoch is higher than each old one after an operator deletes the Secret.
func rotateGeneveKeys(keys []geneveKey, now time.Time) []geneveKey {
	keys = slices.Clone(keys)
	n := len(keys)
	if n == 0 || !now.Add(geneveLead).Before(keys[n-1].NotBefore.Add(geneveRotation)) {
		k := geneveKey{Epoch: uint32(now.Unix()), Key: make([]byte, geneveKeySize), NotBefore: now}
		if n > 0 {
			k.Epoch, k.NotBefore = keys[n-1].Epoch+1, now.Add(geneveLead)
		}
		rand.Read(k.Key)
		keys = append(keys, k)
	}
	for len(keys) > 1 && now.After(keys[1].NotBefore.Add(geneveGrace)) {
		keys = keys[1:]
	}
	return keys
}

// ownSecrets has the parsed content of the Secrets that the controller writes.
type ownSecrets struct {
	authorities, interception []authority
	geneve                    []geneveKey
	dictionary                dictionaryRecord
	emergencyValidity         time.Duration
}

func (o ownSecrets) geneveResources() map[string]*pb.Resource {
	out := make(map[string]*pb.Resource, len(o.geneve))
	for i, k := range o.geneve {
		// The newest key stays valid while the controller does not operate.
		end := k.NotBefore.Add(geneveRotation + o.emergencyValidity)
		if i+1 < len(o.geneve) {
			end = o.geneve[i+1].NotBefore.Add(geneveGrace)
		}
		name := "geneve/" + strconv.FormatUint(uint64(k.Epoch), 10)
		out[name] = &pb.Resource{Name: name, Kind: &pb.Resource_GeneveKey{GeneveKey: &pb.GeneveKey{
			Epoch: k.Epoch, Key: k.Key, NotBeforeUnixMs: k.NotBefore.UnixMilli(), NotAfterUnixMs: end.UnixMilli(),
		}}}
	}
	return out
}

// readOwnSecrets reads the data of the own Secrets if their version changed.
func (b *stateBuilder) readOwnSecrets(ctx context.Context, all []metav1.PartialObjectMetadata) (ownSecrets, error) {
	current := map[string]*corev1.Secret{}
	for i := range all {
		o := &all[i]
		if o.Namespace != b.opts.Namespace || !slices.Contains(secretNames, o.Name) {
			continue
		}
		if old := b.own[o.Name]; old != nil && old.ResourceVersion == o.ResourceVersion {
			current[o.Name] = old
			continue
		}
		secret, err := readSecret(ctx, b.live, b.opts.Namespace, o.Name)
		if err != nil {
			return ownSecrets{}, err
		}
		current[o.Name] = secret
	}
	b.own = current

	data := func(name string) map[string][]byte {
		if current[name] == nil {
			return nil
		}
		return current[name].Data
	}
	out := ownSecrets{emergencyValidity: b.opts.EmergencyValidity}
	var errs [4]error
	out.authorities, errs[0] = parseAuthorities(data(authoritySecret))
	out.interception, errs[1] = parseAuthorities(data(interceptionSecret))
	out.geneve, errs[2] = parseGeneveKeys(data(geneveSecret))
	out.dictionary, errs[3] = parseDictionaryRecord(data(dictionarySecret))
	return out, errors.Join(errs[:]...)
}

// readSecret returns an empty Secret if it does not exist.
func readSecret(ctx context.Context, r client.Reader, namespace, name string) (*corev1.Secret, error) {
	s := &corev1.Secret{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, s); client.IgnoreNotFound(err) != nil {
		return nil, fmt.Errorf("reading the Secret %s: %w", name, err)
	}
	return s, nil
}

// secretReconciler makes and rotates the Secrets of the controller, and publishes
// the CA certificates. Only the leader runs it.
type secretReconciler struct {
	client client.Client
	live   client.Reader
	opts   Options
}

// rotationInterval is less than geneveLead.
const rotationInterval = time.Minute

func (r *secretReconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	policies := &v1alpha1.FlowLatticePolicyList{}
	if err := r.client.List(ctx, policies, client.UnsafeDisableDeepCopy); err != nil {
		return ctrl.Result{}, fmt.Errorf("listing policies: %w", err)
	}
	intercept := map[string]struct{}{}
	for i := range policies.Items {
		if p := &policies.Items[i]; usesIntercept(p) {
			intercept[p.Namespace] = struct{}{}
		}
	}

	now := time.Now()
	errs := []error{r.dictionary(ctx)}
	if r.opts.SPIFFE == nil {
		errs = append(errs, r.authority(ctx, authoritySecret, "Rhodamine controller CA", now, func(ca string) error {
			return r.publish(ctx, r.opts.Namespace, authorityConfigMap, "controller", ca)
		}))
	}
	errs = append(errs, r.geneve(ctx, now), r.interception(ctx, intercept, now))
	return ctrl.Result{RequeueAfter: rotationInterval}, errors.Join(errs...)
}

// authority rotates the CAs in a Secret. It publishes the certificates before a
// replica can sign with a new CA.
func (r *secretReconciler) authority(ctx context.Context, name, commonName string, now time.Time, publish func(ca string) error) error {
	secret, err := readSecret(ctx, r.live, r.opts.Namespace, name)
	if err != nil {
		return err
	}
	old, err := parseAuthorities(secret.Data)
	if err != nil {
		return fmt.Errorf("the Secret %s is not valid; delete it to make a new CA: %w", name, err)
	}
	authorities, err := rotateAuthorities(old, commonName, now)
	if err != nil {
		return err
	}
	if err := publish(bundle(authorities)); err != nil {
		return err
	}
	return r.write(ctx, secret, name, encodeAuthorities(authorities))
}

// dictionary stores the epochs of the dictionary. Replicas use an epoch only after
// this, so that the record has each epoch that a label can have.
func (r *secretReconciler) dictionary(ctx context.Context) error {
	d := &v1alpha1.CompartmentDictionary{}
	if err := r.client.Get(ctx, types.NamespacedName{Name: v1alpha1.DictionaryName}, d); apierrors.IsNotFound(err) {
		return nil
	} else if err != nil {
		return fmt.Errorf("reading the dictionary: %w", err)
	}
	secret, err := readSecret(ctx, r.live, r.opts.Namespace, dictionarySecret)
	if err != nil {
		return err
	}
	record, err := parseDictionaryRecord(secret.Data)
	if err != nil {
		return fmt.Errorf("the Secret %s is not valid: %w", dictionarySecret, err)
	}
	next, err := record.accept(d.Spec)
	if err != nil {
		return nil // the status of the dictionary has the error
	}
	data, err := json.Marshal(next)
	if err != nil {
		return fmt.Errorf("encoding the epochs of the dictionary: %w", err)
	}
	return r.write(ctx, secret, dictionarySecret, map[string][]byte{dictionaryFile: data})
}

func (r *secretReconciler) geneve(ctx context.Context, now time.Time) error {
	secret, err := readSecret(ctx, r.live, r.opts.Namespace, geneveSecret)
	if err != nil {
		return err
	}
	keys, err := parseGeneveKeys(secret.Data)
	if err != nil {
		return fmt.Errorf("the Secret %s is not valid; delete it to make a new key: %w", geneveSecret, err)
	}
	data, err := json.Marshal(rotateGeneveKeys(keys, now))
	if err != nil {
		return fmt.Errorf("encoding the Geneve keys: %w", err)
	}
	return r.write(ctx, secret, geneveSecret, map[string][]byte{geneveFile: data})
}

// interception publishes the interception CA in each namespace that uses it, and
// removes it from the other namespaces.
func (r *secretReconciler) interception(ctx context.Context, namespaces map[string]struct{}, now time.Time) error {
	var errs []error
	if len(namespaces) > 0 {
		errs = append(errs, r.authority(ctx, interceptionSecret, "Rhodamine interception CA", now, func(ca string) error {
			var errs []error
			for namespace := range namespaces {
				errs = append(errs, r.publish(ctx, namespace, interceptionConfigMap, "interception", ca))
			}
			return errors.Join(errs...)
		}))
	}
	published := &metav1.PartialObjectMetadataList{}
	published.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("ConfigMapList"))
	if err := r.live.List(ctx, published, client.MatchingLabels{managedByLabel: "rhodamine", componentLabel: "interception"}); err != nil {
		return errors.Join(append(errs, fmt.Errorf("listing the ConfigMaps of the interception CA: %w", err))...)
	}
	for i := range published.Items {
		o := &published.Items[i]
		if _, used := namespaces[o.Namespace]; used || o.Name != interceptionConfigMap {
			continue
		}
		errs = append(errs, client.IgnoreNotFound(r.client.Delete(ctx, o)))
	}
	return errors.Join(errs...)
}

func (r *secretReconciler) publish(ctx context.Context, namespace, name, component, ca string) error {
	config := corev1ac.ConfigMap(name, namespace).
		WithLabels(map[string]string{managedByLabel: "rhodamine", componentLabel: component}).
		WithData(map[string]string{authorityFile: ca})
	if err := r.client.Apply(ctx, config, fieldOwner, client.ForceOwnership); err != nil {
		return fmt.Errorf("writing the ConfigMap %s/%s: %w", namespace, name, err)
	}
	return nil
}

// write stores data. The API server rejects it if a different leader changed the
// Secret after the read.
func (r *secretReconciler) write(ctx context.Context, secret *corev1.Secret, name string, data map[string][]byte) error {
	if secret.ResourceVersion == "" {
		secret = &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: r.opts.Namespace, Name: name, Labels: map[string]string{managedByLabel: "rhodamine"}},
			Data:       data,
		}
		if err := r.client.Create(ctx, secret); err != nil {
			if apierrors.IsAlreadyExists(err) {
				return fmt.Errorf("the Secret %s changed during the rotation: %w", name, err)
			}
			return fmt.Errorf("creating the Secret %s: %w", name, err)
		}
		return nil
	}
	if equalData(secret.Data, data) {
		return nil
	}
	secret.Data = data
	if err := r.client.Update(ctx, secret); err != nil {
		return fmt.Errorf("updating the Secret %s: %w", name, err)
	}
	return nil
}

func equalData(a, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for name, v := range a {
		if other, ok := b[name]; !ok || !bytes.Equal(v, other) {
			return false
		}
	}
	return true
}

// leafSource makes server certificates in memory. Thus each replica can serve, and
// no key of a server certificate is in the API.
type leafSource struct {
	store *store
	names []string

	mu     sync.Mutex
	parent *x509.Certificate
	leaf   *tls.Certificate
}

func (l *leafSource) certificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	st, _ := l.store.get()
	if st == nil || len(st.authorities) == 0 {
		return nil, errors.New("the controller has no CA yet")
	}
	now := time.Now()
	ca := signer(st.authorities, now)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.leaf != nil && l.parent.Equal(ca.certificate) && now.Before(l.leaf.Leaf.NotAfter.Add(-leafLifetime/2)) {
		return l.leaf, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating the key of the server certificate: %w", err)
	}
	leaf, err := sign(&x509.Certificate{
		Subject:     pkix.Name{CommonName: "controller"},
		DNSNames:    l.names,
		NotBefore:   now.Add(-clockSkew),
		NotAfter:    now.Add(leafLifetime),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca.certificate, key, ca.key)
	if err != nil {
		return nil, err
	}
	l.parent = ca.certificate
	l.leaf = &tls.Certificate{Certificate: [][]byte{leaf.certificate.Raw}, PrivateKey: leaf.key, Leaf: leaf.certificate}
	return l.leaf, nil
}

func usesIntercept(p *v1alpha1.FlowLatticePolicy) bool {
	intercepts := func(d *v1alpha1.Destination) bool { return d.TLS != nil && d.TLS.Mode == v1alpha1.TLSIntercept }
	return slices.ContainsFunc(p.Spec.Sources, func(s v1alpha1.Source) bool { return intercepts(&s.Match) }) ||
		slices.ContainsFunc(p.Spec.SinkGuards, func(g v1alpha1.SinkGuard) bool { return intercepts(&g.Target) })
}
