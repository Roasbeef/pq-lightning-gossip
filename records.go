package pqgossip

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/tlv"
)

const (
	// P521KeySize is the length of a P-521 public key: a compressed SEC 1
	// point. The base layer has not fixed this encoding (assumption A5 of
	// the spec).
	P521KeySize = 67

	// P521SigSize is the length of a P-521 signature: a compressed nonce
	// point and a 66-byte scalar. The base layer has not fixed this
	// encoding either.
	P521SigSize = 133

	// ShrincsKeySize is the length of a SHRINCS public key.
	ShrincsKeySize = 48

	// NodeIDSize is the length of a node id, the tagged hash of an
	// identity record.
	NodeIDSize = 32

	// HashSize is the length of one hash of a batch proof's path or of
	// the PQC leaf's path.
	HashSize = sha256.Size

	// PQCLeafPathSize is the length of the pqc_leaf_path record of
	// channel_announcement_2: the two sibling hashes from the PQC leaf to
	// the funding output's root.
	PQCLeafPathSize = 2 * HashSize
)

// ErrRecord is returned when a record's value does not have the form the spec
// gives it.
var ErrRecord = errors.New("pqgossip: malformed record")

// fixedRecord returns a record whose value is exactly the bytes of b, which
// the caller slices from an array field so that decoding fills the array. The
// type is zero, since tlv.RecordT supplies the real one.
func fixedRecord(b []byte) tlv.Record {
	size := uint64(len(b))

	encode := func(w io.Writer, _ interface{}, _ *[8]byte) error {
		_, err := w.Write(b)

		return err
	}
	decode := func(r io.Reader, _ interface{}, _ *[8]byte,
		l uint64) error {

		if l != size {
			return fmt.Errorf("%w: %d bytes where %d are required",
				ErrRecord, l, size)
		}
		_, err := io.ReadFull(r, b)

		return err
	}

	return tlv.MakeStaticRecord(0, nil, size, encode, decode)
}

// P521Key is a P-521 public key. The package does not check that the bytes
// are a point on the curve.
type P521Key [P521KeySize]byte

// Record returns the key's TLV record.
func (k *P521Key) Record() tlv.Record {
	return fixedRecord(k[:])
}

// ShrincsKey is a SHRINCS public key.
type ShrincsKey [ShrincsKeySize]byte

// Record returns the key's TLV record.
func (k *ShrincsKey) Record() tlv.Record {
	return fixedRecord(k[:])
}

// SigScheme is the first byte of a signature field. It says which of the
// signer's keys made the signature, and so how to read the rest.
type SigScheme byte

const (
	// SchemeP521 is a P-521 signature.
	SchemeP521 SigScheme = 0x01

	// SchemeShrincs is a SHRINCS signature, stateful or stateless. The
	// signature's own first byte says which.
	SchemeShrincs SigScheme = 0x02

	// SchemeHybrid is a P-521 signature followed by a SHRINCS signature.
	SchemeHybrid SigScheme = 0x03
)

// SigField is the spec's signature field: a scheme byte and the signature
// bytes, which run to the end of the record. Every signature in every message
// is one, so that a scheme can be added without a new record.
type SigField struct {
	// Scheme identifies the signature scheme.
	Scheme SigScheme

	// Sig is the signature. For the hybrid scheme it is the P-521
	// signature and then the SHRINCS one.
	Sig []byte
}

// Record returns the field's TLV record.
func (s *SigField) Record() tlv.Record {
	size := func() uint64 {
		return 1 + uint64(len(s.Sig))
	}
	encode := func(w io.Writer, _ interface{}, _ *[8]byte) error {
		if _, err := w.Write([]byte{byte(s.Scheme)}); err != nil {
			return err
		}
		_, err := w.Write(s.Sig)

		return err
	}
	decode := func(r io.Reader, _ interface{}, _ *[8]byte,
		l uint64) error {

		if l < 1 {
			return fmt.Errorf("%w: empty signature field",
				ErrRecord)
		}
		raw := make([]byte, l)
		if _, err := io.ReadFull(r, raw); err != nil {
			return err
		}
		s.Scheme, s.Sig = SigScheme(raw[0]), raw[1:]

		return nil
	}

	return tlv.MakeDynamicRecord(0, nil, size, encode, decode)
}

// IdentityRecord is a node's identity: its P-521 key and its SHRINCS key, as
// a TLV stream of its own. The node id is a hash of the serialized stream, so
// the record keeps any odd record it does not know and writes it back.
type IdentityRecord struct {
	// P521 is the key for SchemeP521.
	P521 tlv.RecordT[tlv.TlvType0, P521Key]

	// Shrincs is the key for SchemeShrincs.
	Shrincs tlv.RecordT[tlv.TlvType2, ShrincsKey]

	// Extra holds the records of unknown odd type, by type. They are part
	// of what the node id commits to.
	Extra map[uint64][]byte
}

// NewIdentityRecord returns the identity record of the two keys.
func NewIdentityRecord(p521 P521Key, shrincs ShrincsKey) IdentityRecord {
	return IdentityRecord{
		P521:    tlv.NewRecordT[tlv.TlvType0](p521),
		Shrincs: tlv.NewRecordT[tlv.TlvType2](shrincs),
	}
}

// records returns the stream's records in ascending order of type.
func (i *IdentityRecord) records() []tlv.Record {
	producers := []tlv.RecordProducer{&i.P521, &i.Shrincs}
	producers = append(producers, lnwire.RecordsAsProducers(
		tlv.MapToRecords(i.Extra),
	)...)

	return lnwire.ProduceRecordsSorted(producers...)
}

// Serialize returns the record as the TLV stream the node id is computed
// over.
func (i *IdentityRecord) Serialize() ([]byte, error) {
	var buf bytes.Buffer
	if err := lnwire.EncodeRecordsTo(&buf, i.records()); err != nil {
		return nil, err
	}

	return buf.Bytes(), nil
}

// NodeID returns H_tag("lightning/node_id", identity_record).
func (i *IdentityRecord) NodeID() ([NodeIDSize]byte, error) {
	raw, err := i.Serialize()
	if err != nil {
		return [NodeIDSize]byte{}, err
	}

	return taggedHash("lightning/node_id", raw), nil
}

// Record returns the TLV record that carries the identity record inside a
// message.
func (i *IdentityRecord) Record() tlv.Record {
	size := func() uint64 {
		// Encoding to a buffer cannot fail for these records.
		raw, _ := i.Serialize()

		return uint64(len(raw))
	}
	encode := func(w io.Writer, _ interface{}, _ *[8]byte) error {
		return lnwire.EncodeRecordsTo(w, i.records())
	}
	decode := func(r io.Reader, _ interface{}, _ *[8]byte,
		l uint64) error {

		typeMap, err := decodeRecords(
			io.LimitReader(r, int64(l)), &i.P521, &i.Shrincs,
		)
		if err != nil {
			return err
		}
		err = requirePresent(
			typeMap, i.P521.TlvType(), i.Shrincs.TlvType(),
		)
		if err != nil {
			return err
		}

		// What is left is the unknown odd records, which the node id
		// commits to.
		i.Extra = nil
		for typ, value := range typeMap {
			if value == nil {
				continue
			}
			if i.Extra == nil {
				i.Extra = make(map[uint64][]byte)
			}
			i.Extra[uint64(typ)] = value
		}

		return nil
	}

	return tlv.MakeDynamicRecord(0, nil, size, encode, decode)
}

// PQCLeafPath is the pqc_leaf_path record of channel_announcement_2: the
// sibling hashes on the path from the funding output's PQC leaf to its root,
// nearest first. With the two SHRINCS funding keys, which make the PQC leaf,
// they let a verifier recompute the root without learning the P-521 funding
// keys, which stay behind ECCLeafHash.
type PQCLeafPath struct {
	// CombinedLeafHash is the hash of the leaf that needs both kinds of
	// key, the PQC leaf's sibling.
	CombinedLeafHash [HashSize]byte

	// ECCLeafHash is the hash of the ECC leaf, the sibling of the branch
	// that holds the other two leaves.
	ECCLeafHash [HashSize]byte
}

// Record returns the path's TLV record. Its value is exactly
// PQCLeafPathSize bytes.
func (p *PQCLeafPath) Record() tlv.Record {
	encode := func(w io.Writer, _ interface{}, _ *[8]byte) error {
		if _, err := w.Write(p.CombinedLeafHash[:]); err != nil {
			return err
		}
		_, err := w.Write(p.ECCLeafHash[:])

		return err
	}
	decode := func(r io.Reader, _ interface{}, _ *[8]byte,
		l uint64) error {

		if l != PQCLeafPathSize {
			return fmt.Errorf("%w: PQC leaf path of %d bytes",
				ErrRecord, l)
		}
		if _, err := io.ReadFull(r, p.CombinedLeafHash[:]); err != nil {
			return err
		}
		_, err := io.ReadFull(r, p.ECCLeafHash[:])

		return err
	}

	return tlv.MakeStaticRecord(0, nil, PQCLeafPathSize, encode, decode)
}

const (
	// KemUsageOnion marks a KEM key as the node's onion key for its suite.
	KemUsageOnion byte = 1 << 0

	// KemUsageTransport marks a KEM key as the node's static key for the
	// transport handshake.
	KemUsageTransport byte = 1 << 1

	// kemKeyHeader is the bytes of a kem_key before the public key: the
	// suite, the usage and the length.
	kemKeyHeader = 2 + 1 + 2
)

// KemKey is one static KEM public key a node advertises.
type KemKey struct {
	// Suite names the pq-sphinx suite the key belongs to. No suite
	// identifier is assigned yet.
	Suite uint16

	// Usage is a bit field of KemUsageOnion and KemUsageTransport.
	Usage byte

	// PublicKey is the key, whose length the suite fixes.
	PublicKey []byte
}

// KemKeys is the value of the kem_keys record of node_announcement_2: the
// entries one after another.
type KemKeys []KemKey

// Record returns the list's TLV record.
func (k *KemKeys) Record() tlv.Record {
	size := func() uint64 {
		var n uint64
		for _, key := range *k {
			n += kemKeyHeader + uint64(len(key.PublicKey))
		}

		return n
	}
	encode := func(w io.Writer, _ interface{}, _ *[8]byte) error {
		for _, key := range *k {
			if len(key.PublicKey) > 0xffff {
				return fmt.Errorf("%w: KEM key of %d bytes",
					ErrRecord, len(key.PublicKey))
			}

			var header [kemKeyHeader]byte
			binary.BigEndian.PutUint16(header[0:2], key.Suite)
			header[2] = key.Usage
			binary.BigEndian.PutUint16(
				header[3:5], uint16(len(key.PublicKey)),
			)
			if _, err := w.Write(header[:]); err != nil {
				return err
			}
			if _, err := w.Write(key.PublicKey); err != nil {
				return err
			}
		}

		return nil
	}
	decode := func(r io.Reader, _ interface{}, _ *[8]byte,
		l uint64) error {

		raw := make([]byte, l)
		if _, err := io.ReadFull(r, raw); err != nil {
			return err
		}

		var keys KemKeys
		for len(raw) > 0 {
			if len(raw) < kemKeyHeader {
				return fmt.Errorf("%w: truncated KEM key",
					ErrRecord)
			}
			n := int(binary.BigEndian.Uint16(raw[3:5]))
			if len(raw) < kemKeyHeader+n {
				return fmt.Errorf("%w: KEM key of %d bytes "+
					"overruns its record", ErrRecord, n)
			}
			keys = append(keys, KemKey{
				Suite: binary.BigEndian.Uint16(raw[0:2]),
				Usage: raw[2],
				PublicKey: bytes.Clone(
					raw[kemKeyHeader : kemKeyHeader+n],
				),
			})
			raw = raw[kemKeyHeader+n:]
		}
		*k = keys

		return nil
	}

	return tlv.MakeDynamicRecord(0, nil, size, encode, decode)
}

// BatchProof is the batch_proof record of channel_update_2: the update's
// position among the leaves of its batch and the hashes on the path to the
// root. The root is not sent, since folding the path produces it.
type BatchProof struct {
	// Index is the leaf's position. Bit k says that the node at level k
	// of the path is a right child.
	Index uint16

	// Path is the sibling hashes from the leaf up.
	Path [][HashSize]byte
}

// Record returns the proof's TLV record.
func (b *BatchProof) Record() tlv.Record {
	size := func() uint64 {
		return 2 + HashSize*uint64(len(b.Path))
	}
	encode := func(w io.Writer, _ interface{}, _ *[8]byte) error {
		var index [2]byte
		binary.BigEndian.PutUint16(index[:], b.Index)
		if _, err := w.Write(index[:]); err != nil {
			return err
		}
		for i := range b.Path {
			if _, err := w.Write(b.Path[i][:]); err != nil {
				return err
			}
		}

		return nil
	}
	decode := func(r io.Reader, _ interface{}, _ *[8]byte,
		l uint64) error {

		if l < 2 || (l-2)%HashSize != 0 {
			return fmt.Errorf("%w: batch proof of %d bytes",
				ErrRecord, l)
		}
		raw := make([]byte, l)
		if _, err := io.ReadFull(r, raw); err != nil {
			return err
		}

		b.Index = binary.BigEndian.Uint16(raw[:2])
		b.Path = nil
		for raw = raw[2:]; len(raw) > 0; raw = raw[HashSize:] {
			b.Path = append(b.Path, [HashSize]byte(raw))
		}

		return nil
	}

	return tlv.MakeDynamicRecord(0, nil, size, encode, decode)
}

// sciddirRecord returns the record of a short_channel_id in the sciddir form:
// a direction byte and the eight bytes of the id. lnwire has the type but
// keeps its record to itself.
func sciddirRecord[T tlv.TlvType](
	r *tlv.RecordT[T, lnwire.SciddirIntro]) *tlv.Record {

	encode := func(w io.Writer, _ interface{}, _ *[8]byte) error {
		if r.Val.Direction > 1 {
			return fmt.Errorf("%w: direction byte %d", ErrRecord,
				r.Val.Direction)
		}
		if _, err := w.Write([]byte{r.Val.Direction}); err != nil {
			return err
		}
		_, err := w.Write(r.Val.SCID[:])

		return err
	}
	decode := func(rd io.Reader, _ interface{}, _ *[8]byte,
		l uint64) error {

		var raw [9]byte
		if l != uint64(len(raw)) {
			return fmt.Errorf("%w: sciddir of %d bytes",
				ErrRecord, l)
		}
		if _, err := io.ReadFull(rd, raw[:]); err != nil {
			return err
		}
		val, err := lnwire.NewSciddirIntro(raw[0], [8]byte(raw[1:]))
		if err != nil {
			return err
		}
		r.Val = val

		return nil
	}

	record := tlv.MakeStaticRecord(r.TlvType(), nil, 9, encode, decode)

	return &record
}

// tu64Record returns r's record in BOLT 1's tu64 encoding, which drops
// leading zero bytes.
func tu64Record[T tlv.TlvType](r *tlv.RecordT[T, uint64]) *tlv.Record {
	record := tlv.MakeDynamicRecord(
		r.TlvType(), &r.Val,
		func() uint64 {
			return tlv.SizeTUint64(r.Val)
		},
		tlv.ETUint64, tlv.DTUint64,
	)

	return &record
}

// tu32Record returns r's record in BOLT 1's tu32 encoding.
func tu32Record[T tlv.TlvType](r *tlv.RecordT[T, uint32]) *tlv.Record {
	record := tlv.MakeDynamicRecord(
		r.TlvType(), &r.Val,
		func() uint64 {
			return tlv.SizeTUint32(r.Val)
		},
		tlv.ETUint32, tlv.DTUint32,
	)

	return &record
}

// addOptTU64 appends r's tu64 record to producers if r is set.
func addOptTU64[T tlv.TlvType](producers *[]tlv.RecordProducer,
	r tlv.OptionalRecordT[T, uint64]) {

	r.WhenSome(func(r tlv.RecordT[T, uint64]) {
		*producers = append(*producers, tu64Record(&r))
	})
}

// addOptTU32 appends r's tu32 record to producers if r is set.
func addOptTU32[T tlv.TlvType](producers *[]tlv.RecordProducer,
	r tlv.OptionalRecordT[T, uint32]) {

	r.WhenSome(func(r tlv.RecordT[T, uint32]) {
		*producers = append(*producers, tu32Record(&r))
	})
}

// requirePresent returns an error if a compulsory type is missing from the
// types a stream decoded.
func requirePresent(typeMap tlv.TypeMap, required ...tlv.Type) error {
	for _, typ := range required {
		if _, ok := typeMap[typ]; !ok {
			return fmt.Errorf("%w: required type %d is missing",
				ErrRecord, typ)
		}
	}

	return nil
}

// requireShrincsScheme returns an error if a funding signature field is not
// under SchemeShrincs. The funding signatures prove control of the SHRINCS
// funding keys, so the spec makes any other scheme byte invalid.
func requireShrincsScheme(fields ...SigField) error {
	for _, field := range fields {
		if field.Scheme != SchemeShrincs {
			return fmt.Errorf("%w: funding signature under scheme "+
				"%#x", ErrRecord, byte(field.Scheme))
		}
	}

	return nil
}

// taggedHash returns SHA256(SHA256(tag) || SHA256(tag) || msg), the tagged
// hash of BIP 340.
func taggedHash(tag string, msg []byte) [sha256.Size]byte {
	tagHash := sha256.Sum256([]byte(tag))

	h := sha256.New()
	h.Write(tagHash[:])
	h.Write(tagHash[:])
	h.Write(msg)

	return [sha256.Size]byte(h.Sum(nil))
}
