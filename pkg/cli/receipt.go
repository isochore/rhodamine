package cli

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/protobuf/encoding/protojson"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/yaml"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/api/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

const (
	payloadType   = "application/vnd.in-toto+json"
	statementType = "https://in-toto.io/Statement/v1"
	predicateType = "https://rhodamine.isochore.github.io/attestation/declassification/v1"

	maxReceipt = 1 << 20
	clockSkew  = 5 * time.Second
)

// storedKeyID is the form "<node>/stored/<epoch>" of a storage key.
var storedKeyID = regexp.MustCompile(`^([a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?)/stored/(0|[1-9][0-9]{0,9})$`)

type envelope struct {
	PayloadType string `json:"payloadType"`
	Payload     []byte `json:"payload"`
	Signatures  []struct {
		KeyID string `json:"keyid"`
		Sig   []byte `json:"sig"`
	} `json:"signatures"`
}

type digestSet struct {
	SHA256 string `json:"sha256"`
}

type statement struct {
	Type    string `json:"_type"`
	Subject []struct {
		Name   string    `json:"name"`
		Digest digestSet `json:"digest"`
	} `json:"subject"`
	PredicateType string `json:"predicateType"`
	Predicate     struct {
		Time             time.Time `json:"time"`
		Node             string    `json:"node"`
		KeyEpoch         *uint32   `json:"keyEpoch"`
		SourceWorkloadID string    `json:"sourceWorkloadId"`
		Binding          string    `json:"binding"`
		ImageDigests     []string  `json:"imageDigests"`
		Input            struct {
			Digest digestSet `json:"digest"`
		} `json:"input"`
		InputLabel  json.RawMessage `json:"inputLabel"`
		OutputLabel json.RawMessage `json:"outputLabel"`
	} `json:"predicate"`
}

// keySource returns the storage key of a node. It must not use the receipt.
type keySource func(node string, epoch uint32) (*v1alpha1.NodeKey, error)

// receiptResult is the verified content of a receipt.
type receiptResult struct {
	Time         time.Time `json:"time"`
	Node         string    `json:"node"`
	KeyEpoch     uint32    `json:"keyEpoch"`
	Source       string    `json:"sourceWorkloadId"`
	Binding      string    `json:"binding"`
	ImageDigests []string  `json:"imageDigests"`
	InputSHA256  string    `json:"inputSha256"`
	OutputSHA256 string    `json:"outputSha256"`
	InputLabel   labelView `json:"inputLabel"`
	OutputLabel  labelView `json:"outputLabel"`
}

// verifyReceipt checks the signature over the exact payload bytes before it
// reads the payload.
func verifyReceipt(receipt []byte, keys keySource) (*receiptResult, error) {
	var env envelope
	if err := json.Unmarshal(receipt, &env); err != nil {
		return nil, fmt.Errorf("the receipt is not a DSSE envelope: %w", err)
	}
	if env.PayloadType != payloadType {
		return nil, fmt.Errorf("the payload type %q is not %s", env.PayloadType, payloadType)
	}
	if len(env.Signatures) != 1 {
		return nil, fmt.Errorf("the receipt has %d signatures, not 1", len(env.Signatures))
	}
	id := storedKeyID.FindStringSubmatch(env.Signatures[0].KeyID)
	if id == nil {
		return nil, fmt.Errorf("the key ID %q is not <node>/stored/<epoch>", env.Signatures[0].KeyID)
	}
	n, err := strconv.ParseUint(id[3], 10, 32)
	if err != nil {
		return nil, fmt.Errorf("the epoch in the key ID is not valid: %w", err)
	}
	node, epoch := id[1], uint32(n)
	key, err := keys(node, epoch)
	if err != nil {
		return nil, err
	}
	if len(key.PublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("the public key of %s has %d bytes", env.Signatures[0].KeyID, len(key.PublicKey))
	}
	if !lattice.VerifyStrict(key.PublicKey, preAuthentication(env.PayloadType, env.Payload), env.Signatures[0].Sig) {
		return nil, errors.New("the signature is not valid")
	}

	var s statement
	if err := json.Unmarshal(env.Payload, &s); err != nil {
		return nil, fmt.Errorf("the payload is not an in-toto statement: %w", err)
	}
	p := &s.Predicate
	switch {
	case s.Type != statementType || s.PredicateType != predicateType:
		return nil, fmt.Errorf("the statement has the type %q and the predicate type %q", s.Type, s.PredicateType)
	case p.KeyEpoch == nil || p.Node != node || *p.KeyEpoch != epoch:
		return nil, errors.New("the key ID does not match the node and the epoch in the signed statement")
	case len(s.Subject) != 1:
		return nil, fmt.Errorf("the statement has %d subjects, not 1", len(s.Subject))
	case p.Time.Before(key.NotBefore.Add(-clockSkew)) || p.Time.After(key.NotAfter.Add(clockSkew)):
		return nil, fmt.Errorf("the key was not valid at %s", p.Time.Format(time.RFC3339))
	}
	in, err := parseLabel(p.InputLabel)
	if err != nil {
		return nil, err
	}
	out, err := parseLabel(p.OutputLabel)
	if err != nil {
		return nil, err
	}
	return &receiptResult{
		Time: p.Time, Node: node, KeyEpoch: epoch, Source: p.SourceWorkloadID, Binding: p.Binding, ImageDigests: p.ImageDigests,
		InputSHA256: p.Input.Digest.SHA256, OutputSHA256: s.Subject[0].Digest.SHA256, InputLabel: in, OutputLabel: out,
	}, nil
}

// preAuthentication is the DSSE encoding of the signed bytes.
func preAuthentication(payloadType string, payload []byte) []byte {
	return append(fmt.Appendf(nil, "DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload)), payload...)
}

func parseLabel(raw json.RawMessage) (labelView, error) {
	var p pb.Label
	if err := protojson.Unmarshal(raw, &p); err != nil {
		return labelView{}, fmt.Errorf("the statement has a label that is not valid: %w", err)
	}
	l, err := lattice.LabelFromProto(&p)
	if err != nil {
		return labelView{}, fmt.Errorf("the statement has a label that is not valid: %w", err)
	}
	return newLabelView(l, nil), nil
}

func verifyCommand(o *options) *cobra.Command {
	var keyFile, input, output string
	c := &cobra.Command{
		Use: "verify [FILE]", Short: "Verify a declassification receipt",
		Long: `Verify the signature and the content of a declassification receipt.

The public key comes from the FlowNode object of the node. Use --key-file to
verify a receipt without the cluster. The file has a FlowNode in YAML or JSON:
  kubectl get flownode NODE -o yaml > node.yaml`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			receipt, err := readInput(cmd.InOrStdin(), args)
			if err != nil {
				return err
			}
			keys := fileKeys(keyFile)
			if keyFile == "" {
				kube, _, err := o.connect(cmd.ErrOrStderr())
				if err != nil {
					return err
				}
				keys = func(node string, epoch uint32) (*v1alpha1.NodeKey, error) {
					var n v1alpha1.FlowNode
					if err := kube.Get(cmd.Context(), types.NamespacedName{Name: node}, &n); err != nil {
						return nil, fmt.Errorf("reading the keys of node %s: %w", node, err)
					}
					return storedKey(&n, epoch)
				}
			}
			r, err := verifyReceipt(receipt, keys)
			if err != nil {
				return fmt.Errorf("the receipt is not valid: %w", err)
			}
			if err := errors.Join(compareDigest(input, "input", r.InputSHA256), compareDigest(output, "output", r.OutputSHA256)); err != nil {
				return err
			}
			return o.print(cmd.OutOrStdout(), r, func(w io.Writer) {
				row(w, "Result:", "valid")
				row(w, "Time:", r.Time.Format(time.RFC3339))
				row(w, "Node:", r.Node)
				row(w, "Source:", r.Source)
				row(w, "Binding:", r.Binding)
				for _, d := range r.ImageDigests {
					row(w, "Image:", d)
				}
				row(w, "Input:", "sha256:"+r.InputSHA256+"  "+r.InputLabel.String())
				row(w, "Output:", "sha256:"+r.OutputSHA256+"  "+r.OutputLabel.String())
			})
		},
	}
	c.Flags().StringVar(&keyFile, "key-file", "", "file with the FlowNode object that has the public key")
	c.Flags().StringVar(&input, "input", "", "file with the request body, to compare its digest")
	c.Flags().StringVar(&output, "result", "", "file with the transformed body, to compare its digest")
	return c
}

func readInput(stdin io.Reader, args []string) ([]byte, error) {
	in := stdin
	if len(args) == 1 && args[0] != "-" {
		f, err := os.Open(args[0])
		if err != nil {
			return nil, fmt.Errorf("reading the receipt: %w", err)
		}
		defer func() { _ = f.Close() }()
		in = f
	}
	b, err := io.ReadAll(io.LimitReader(in, maxReceipt+1))
	if err != nil {
		return nil, fmt.Errorf("reading the receipt: %w", err)
	}
	if len(b) > maxReceipt {
		return nil, fmt.Errorf("the receipt has more than %d bytes", maxReceipt)
	}
	return b, nil
}

func fileKeys(path string) keySource {
	return func(node string, epoch uint32) (*v1alpha1.NodeKey, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading the key file: %w", err)
		}
		var n v1alpha1.FlowNode
		if err := yaml.UnmarshalStrict(b, &n); err != nil {
			return nil, fmt.Errorf("reading the key file: %w", err)
		}
		if n.Name != node {
			return nil, fmt.Errorf("the key file is for node %q, and the receipt is from node %q", n.Name, node)
		}
		return storedKey(&n, epoch)
	}
}

func storedKey(n *v1alpha1.FlowNode, epoch uint32) (*v1alpha1.NodeKey, error) {
	for i := range n.Status.Keys {
		if k := &n.Status.Keys[i]; k.Usage == v1alpha1.KeyStored && k.Epoch == int64(epoch) {
			return k, nil
		}
	}
	return nil, fmt.Errorf("node %s has no storage key with the epoch %d", n.Name, epoch)
}

func compareDigest(path, name, want string) error {
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("reading the %s: %w", name, err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("reading the %s: %w", name, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("the %s has the digest sha256:%s, and the receipt has sha256:%s", name, got, want)
	}
	return nil
}
