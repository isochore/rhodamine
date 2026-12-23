package lattice

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"strings"

	"google.golang.org/protobuf/proto"

	pb "github.com/isoyuki/laminar/api/proto/v1alpha1"
)

// FlowHeader is the HTTP header that carries an envelope.
const FlowHeader = "x-laminar-flow-bin"

const (
	envelopeVersion = 1
	signatureDomain = "laminar/flow/v1\x00"
	maxHeaderBytes  = 8 << 10
)

// HTTPBinding binds an envelope to one HTTP request.
func HTTPBinding(method, authority, path string) [32]byte {
	return digest("http\n", method, "\n", authority, "\n", path)
}

// ResponseBinding binds an envelope to the response of the request with nonce.
func ResponseBinding(nonce [16]byte) [32]byte {
	return digest("response\n", string(nonce[:]))
}

// MessageBinding binds an envelope to one stored message.
func MessageBinding(topic, eventID string, payloadDigest [32]byte) [32]byte {
	return digest("message\n", topic, "\n", eventID, "\n", string(payloadDigest[:]))
}

func digest(parts ...string) (sum [32]byte) {
	h := sha256.New()
	for _, p := range parts {
		_, _ = io.WriteString(h, p) // a hash never returns an error
	}
	h.Sum(sum[:0])
	return sum
}

// Sign sets the version and the signature of e.
func Sign(priv ed25519.PrivateKey, e *pb.FlowEnvelope) error {
	e.Version = envelopeVersion
	message, err := signedBytes(e)
	if err != nil {
		return err
	}
	e.Signature = ed25519.Sign(priv, message)
	return nil
}

func signedBytes(e *pb.FlowEnvelope) ([]byte, error) {
	switch {
	case e.GetVersion() != envelopeVersion:
		return nil, fmt.Errorf("envelope version %d is not supported", e.GetVersion())
	case e.Usage < pb.Usage_USAGE_LIVE || e.Usage > pb.Usage_USAGE_STORED:
		return nil, fmt.Errorf("envelope usage %d is not known", e.Usage)
	case len(e.Label) != 16 || len(e.Nonce) != 16 || len(e.BindingSha256) != sha256.Size:
		return nil, fmt.Errorf("envelope field has a wrong length: label %d, nonce %d, binding %d", len(e.Label), len(e.Nonce), len(e.BindingSha256))
	case len(e.SourceWorkloadId) > math.MaxUint16 || len(e.AttestingNodeId) > math.MaxUint16:
		return nil, fmt.Errorf("envelope identifier is too long: workload %d, node %d", len(e.SourceWorkloadId), len(e.AttestingNodeId))
	case strings.ContainsFunc(e.SourceWorkloadId+e.AttestingNodeId, notGraphic):
		return nil, fmt.Errorf("envelope identifier has a character that is not permitted: workload %q, node %q", e.SourceWorkloadId, e.AttestingNodeId)
	}
	b := make([]byte, 0, 128+len(e.SourceWorkloadId)+len(e.AttestingNodeId))
	b = append(b, signatureDomain...)
	b = append(b, byte(e.Usage))
	b = binary.BigEndian.AppendUint32(b, e.KeyEpoch)
	b = append(b, e.Label...)
	b = binary.BigEndian.AppendUint64(b, uint64(e.IssuedAtUnixMs))
	b = append(b, e.Nonce...)
	b = append(b, e.BindingSha256...)
	for _, id := range []string{e.SourceWorkloadId, e.AttestingNodeId} {
		b = binary.BigEndian.AppendUint16(b, uint16(len(id)))
		b = append(b, id...)
	}
	return b, nil
}

// notGraphic keeps line breaks out of headers and logs.
func notGraphic(r rune) bool { return r <= ' ' || r > '~' }

// EncodeHeader returns the value of FlowHeader for e.
func EncodeHeader(e *pb.FlowEnvelope) (string, error) {
	b, err := proto.Marshal(e)
	if err != nil {
		return "", fmt.Errorf("encoding envelope: %w", err)
	}
	return base64.RawStdEncoding.EncodeToString(b), nil
}

// DecodeHeader reads a value of FlowHeader, with or without base64 padding.
func DecodeHeader(value string) (*pb.FlowEnvelope, error) {
	if len(value) > maxHeaderBytes {
		return nil, ErrMalformed
	}
	b, err := base64.RawStdEncoding.Strict().DecodeString(strings.TrimRight(value, "="))
	if err != nil {
		return nil, ErrMalformed
	}
	e := new(pb.FlowEnvelope)
	if err := proto.Unmarshal(b, e); err != nil {
		return nil, ErrMalformed
	}
	return e, nil
}

// VerifyStrict verifies an Ed25519 signature. Unlike crypto/ed25519, it rejects
// a public key or a commitment of small order, because one such signature is
// valid for many messages.
func VerifyStrict(pub ed25519.PublicKey, message, signature []byte) bool {
	return len(pub) == ed25519.PublicKeySize && len(signature) == ed25519.SignatureSize &&
		!smallOrder([32]byte(pub)) && !smallOrder([32]byte(signature[:32])) &&
		ed25519.Verify(pub, message, signature)
}

// smallOrder reports whether b encodes one of the 8 points of small order. The
// table has each y coordinate, and also p and p+1, which decode to 0 and 1.
func smallOrder(b [32]byte) bool {
	b[31] &= 0x7f // the sign of x does not change the order
	switch string(b[:]) {
	case "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
		"\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
		"\x26\xe8\x95\x8f\xc2\xb2\x27\xb0\x45\xc3\xf4\x89\xf2\xef\x98\xf0\xd5\xdf\xac\x05\xd3\xc6\x33\x39\xb1\x38\x02\x88\x6d\x53\xfc\x05",
		"\xc7\x17\x6a\x70\x3d\x4d\xd8\x4f\xba\x3c\x0b\x76\x0d\x10\x67\x0f\x2a\x20\x53\xfa\x2c\x39\xcc\xc6\x4e\xc7\xfd\x77\x92\xac\x03\x7a",
		"\xec\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f",
		"\xed\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f",
		"\xee\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f":
		return true
	}
	return false
}
