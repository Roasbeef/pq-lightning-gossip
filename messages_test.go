package pqgossip

import (
	"bytes"
	"crypto/sha256"
	"net"
	"testing"

	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/tlv"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
)

// genBytes draws exactly n bytes.
func genBytes(t *rapid.T, n int, label string) []byte {
	return rapid.SliceOfN(rapid.Byte(), n, n).Draw(t, label)
}

// genSig draws a signature field with a signature of up to 300 bytes.
func genSig(t *rapid.T, label string) SigField {
	return SigField{
		Scheme: SigScheme(rapid.Byte().Draw(t, label+"/scheme")),
		Sig: rapid.SliceOfN(rapid.Byte(), 0, 300).Draw(
			t, label+"/sig",
		),
	}
}

// genIdentity draws an identity record, sometimes with an unknown odd record.
func genIdentity(t *rapid.T, label string) IdentityRecord {
	id := NewIdentityRecord(
		P521Key(genBytes(t, P521KeySize, label+"/p521")),
		ShrincsKey(genBytes(t, ShrincsKeySize, label+"/shrincs")),
	)
	if rapid.Bool().Draw(t, label+"/extra") {
		id.Extra = map[uint64][]byte{
			3: rapid.SliceOfN(rapid.Byte(), 0, 40).Draw(
				t, label+"/extraValue",
			),
		}
	}

	return id
}

// genFundingKeys draws one node's funding keys.
func genFundingKeys(t *rapid.T, label string) FundingKeys {
	return FundingKeys{
		P521:    P521Key(genBytes(t, P521KeySize, label+"/p521")),
		Shrincs: ShrincsKey(genBytes(t, ShrincsKeySize, label+"/sh")),
	}
}

// genOpt draws either an unset optional record or one set to what gen draws.
func genOpt[T tlv.TlvType, V any](t *rapid.T, label string,
	gen func() tlv.RecordT[T, V]) tlv.OptionalRecordT[T, V] {

	if !rapid.Bool().Draw(t, label) {
		return tlv.OptionalRecordT[T, V]{}
	}

	return tlv.SomeRecordT(gen())
}

// genOptSig draws an optional signature field.
func genOptSig[T tlv.TlvType](t *rapid.T,
	label string) tlv.OptionalRecordT[T, SigField] {

	return genOpt(t, label, func() tlv.RecordT[T, SigField] {
		return tlv.NewRecordT[T](genSig(t, label))
	})
}

// genHash draws 32 bytes.
func genHash(t *rapid.T, label string) [32]byte {
	return [32]byte(genBytes(t, 32, label))
}

// genChainHash draws an optional chain hash.
func genChainHash(t *rapid.T) tlv.OptionalRecordT[tlv.TlvType0, [32]byte] {
	return genOpt(t, "chainHash",
		func() tlv.RecordT[tlv.TlvType0, [32]byte] {
			return tlv.NewPrimitiveRecord[tlv.TlvType0](
				genHash(t, "chain"),
			)
		},
	)
}

// genFeatures draws a feature vector with one bit set.
func genFeatures(t *rapid.T) lnwire.RawFeatureVector {
	return *lnwire.NewRawFeatureVector(lnwire.FeatureBit(
		rapid.IntRange(0, 100).Draw(t, "feature"),
	))
}

// genExtra draws the unknown signed-range records of a message: none, or one
// at an odd type no message defines.
func genExtra(t *rapid.T) lnwire.ExtraSignedFields {
	if !rapid.Bool().Draw(t, "extraSigned") {
		return lnwire.ExtraSignedFields{}
	}

	return lnwire.ExtraSignedFields{
		101: rapid.SliceOfN(rapid.Byte(), 0, 40).Draw(
			t, "extraSignedValue",
		),
	}
}

// genChannelAnnouncement draws a channel_announcement_2.
func genChannelAnnouncement(t *rapid.T) lnwire.Message {
	return &ChannelAnnouncement2{
		ChainHash: genChainHash(t),
		Features: genOpt(t, "features", func() tlv.RecordT[
			tlv.TlvType2, lnwire.RawFeatureVector,
		] {
			return tlv.NewRecordT[tlv.TlvType2](genFeatures(t))
		}),
		ShortChannelID: tlv.NewRecordT[tlv.TlvType4](
			lnwire.NewShortChanIDFromInt(
				rapid.Uint64().Draw(t, "scid"),
			),
		),
		Capacity: tlv.NewPrimitiveRecord[tlv.TlvType6](
			rapid.Uint64().Draw(t, "capacity"),
		),
		Identity1: tlv.NewRecordT[tlv.TlvType8](
			genIdentity(t, "id1"),
		),
		Identity2: tlv.NewRecordT[tlv.TlvType10](
			genIdentity(t, "id2"),
		),
		FundingKeys1: tlv.NewRecordT[tlv.TlvType12](
			genFundingKeys(t, "fk1"),
		),
		FundingKeys2: tlv.NewRecordT[tlv.TlvType14](
			genFundingKeys(t, "fk2"),
		),
		Outpoint: tlv.NewRecordT[tlv.TlvType18](lnwire.OutPoint{
			Hash:  genHash(t, "txid"),
			Index: uint32(rapid.Uint16().Draw(t, "vout")),
		}),
		NodeSignature1: tlv.NewRecordT[tlv.TlvType240](
			genSig(t, "sig1"),
		),
		NodeSignature2: tlv.NewRecordT[tlv.TlvType242](
			genSig(t, "sig2"),
		),
		P521FundingSignature: genOptSig[tlv.TlvType244](t, "p521"),
		ShrincsFundingSignature1: genOptSig[tlv.TlvType246](
			t, "shrincs1",
		),
		ShrincsFundingSignature2: genOptSig[tlv.TlvType248](
			t, "shrincs2",
		),
		ExtraSignedFields: genExtra(t),
	}
}

// genAnnounceSignatures draws an announcement_signatures_2.
func genAnnounceSignatures(t *rapid.T) lnwire.Message {
	return &AnnounceSignatures2{
		ChannelID: tlv.NewRecordT[tlv.TlvType0](
			lnwire.ChannelID(genHash(t, "chanID")),
		),
		ShortChannelID: tlv.NewRecordT[tlv.TlvType2](
			lnwire.NewShortChanIDFromInt(
				rapid.Uint64().Draw(t, "scid"),
			),
		),
		NodeSignature: tlv.NewRecordT[tlv.TlvType4](genSig(t, "sig")),
		FundingTxID: tlv.NewPrimitiveRecord[tlv.TlvType6](
			genHash(t, "txid"),
		),
		P521FundingSignature: genOptSig[tlv.TlvType8](t, "p521"),
		ShrincsFundingSignature: genOptSig[tlv.TlvType10](
			t, "shrincs",
		),
		ExtraSignedFields: genExtra(t),
	}
}

// genOptU32 draws an optional u32 record.
func genOptU32[T tlv.TlvType](t *rapid.T,
	label string) tlv.OptionalRecordT[T, uint32] {

	return genOpt(t, label, func() tlv.RecordT[T, uint32] {
		return tlv.NewPrimitiveRecord[T](
			rapid.Uint32().Draw(t, label+"/v"),
		)
	})
}

// genOptU64 draws an optional u64 record.
func genOptU64[T tlv.TlvType](t *rapid.T,
	label string) tlv.OptionalRecordT[T, uint64] {

	return genOpt(t, label, func() tlv.RecordT[T, uint64] {
		return tlv.NewPrimitiveRecord[T](
			rapid.Uint64().Draw(t, label+"/v"),
		)
	})
}

// genChannelUpdate draws a channel_update_2.
func genChannelUpdate(t *rapid.T) lnwire.Message {
	msg := &ChannelUpdate2{
		ChainHash: genChainHash(t),
		DisabledFlags: genOpt(t, "disabled", func() tlv.RecordT[
			tlv.TlvType6, lnwire.ChanUpdateDisableFlags,
		] {
			return tlv.NewPrimitiveRecord[tlv.TlvType6](
				lnwire.ChanUpdateDisableFlags(
					rapid.Byte().Draw(t, "flags"),
				),
			)
		}),
		BlockHeight: tlv.NewPrimitiveRecord[tlv.TlvType4](
			rapid.Uint32().Draw(t, "height"),
		),
		CLTVExpiryDelta: genOpt(t, "cltv",
			func() tlv.RecordT[tlv.TlvType10, uint16] {
				return tlv.NewPrimitiveRecord[tlv.TlvType10](
					rapid.Uint16().Draw(t, "cltv/v"),
				)
			},
		),
		HTLCMinimumMsat: genOptU64[tlv.TlvType12](t, "htlcMin"),
		HTLCMaximumMsat: genOptU64[tlv.TlvType14](t, "htlcMax"),
		FeeBaseMsat:     genOptU32[tlv.TlvType16](t, "feeBase"),
		FeeProportionalMillionths: genOptU32[tlv.TlvType18](
			t, "feeRate",
		),
		InboundFeeBaseMsat: genOptU32[tlv.TlvType20](t, "inBase"),
		InboundFeeProportionalMillionths: genOptU32[tlv.TlvType22](
			t, "inRate",
		),
		Signature: genOptSig[tlv.TlvType240](t, "sig"),
		BatchProof: genOpt(t, "proof",
			func() tlv.RecordT[tlv.TlvType242, BatchProof] {
				depth := rapid.IntRange(0, 16).Draw(t, "depth")
				proof := BatchProof{
					Index: rapid.Uint16().Draw(t, "index"),
				}
				for i := 0; i < depth; i++ {
					proof.Path = append(
						proof.Path, genHash(t, "path"),
					)
				}

				return tlv.NewRecordT[tlv.TlvType242](proof)
			},
		),
		ExtraSignedFields: genExtra(t),
	}
	msg.ShortChannelID.Val.Direction = rapid.Byte().Draw(t, "dir") & 1
	msg.ShortChannelID.Val.SCID = [8]byte(genBytes(t, 8, "scid"))

	return msg
}

// genChannelUpdateBatch draws a channel_update_batch.
func genChannelUpdateBatch(t *rapid.T) lnwire.Message {
	return &ChannelUpdateBatch{
		ChainHash: genChainHash(t),
		NodeID: tlv.NewPrimitiveRecord[tlv.TlvType2](
			genHash(t, "nodeID"),
		),
		BlockHeight: tlv.NewPrimitiveRecord[tlv.TlvType4](
			rapid.Uint32().Draw(t, "height"),
		),
		UpdateRoot: tlv.NewPrimitiveRecord[tlv.TlvType6](
			genHash(t, "root"),
		),
		UpdateCount: tlv.NewPrimitiveRecord[tlv.TlvType8](
			rapid.Uint16().Draw(t, "count"),
		),
		Signature:         tlv.NewRecordT[tlv.TlvType240](genSig(t, "sig")),
		ExtraSignedFields: genExtra(t),
	}
}

// genNodeAnnouncement draws a node_announcement_2.
func genNodeAnnouncement(t *rapid.T) lnwire.Message {
	var keys KemKeys
	for i := rapid.IntRange(0, 3).Draw(t, "kemKeys"); i > 0; i-- {
		keys = append(keys, KemKey{
			Suite: rapid.Uint16().Draw(t, "suite"),
			Usage: rapid.Byte().Draw(t, "usage"),
			PublicKey: rapid.SliceOfN(rapid.Byte(), 0, 1300).Draw(
				t, "kemKey",
			),
		})
	}

	return &NodeAnnouncement2{
		Features: tlv.NewRecordT[tlv.TlvType0](genFeatures(t)),
		Color: genOpt(t, "color",
			func() tlv.RecordT[tlv.TlvType1, lnwire.Color] {
				return tlv.NewRecordT[tlv.TlvType1](
					lnwire.Color{R: 1, G: 2, B: 3},
				)
			},
		),
		BlockHeight: tlv.NewPrimitiveRecord[tlv.TlvType2](
			rapid.Uint32().Draw(t, "height"),
		),
		Alias: genOpt(t, "alias",
			func() tlv.RecordT[tlv.TlvType3, lnwire.NodeAlias2] {
				return tlv.NewRecordT[tlv.TlvType3](
					lnwire.NodeAlias2("a node"),
				)
			},
		),
		Identity: tlv.NewRecordT[tlv.TlvType4](genIdentity(t, "id")),
		IPV4Addrs: genOpt(t, "ipv4",
			func() tlv.RecordT[tlv.TlvType5, lnwire.IPV4Addrs] {
				return tlv.NewRecordT[tlv.TlvType5](
					lnwire.IPV4Addrs{{
						IP:   net.IPv4(10, 0, 0, 1).To4(),
						Port: 9735,
					}},
				)
			},
		),
		KemKeys: tlv.NewRecordT[tlv.TlvType6](keys),
		IPV6Addrs: genOpt(t, "ipv6",
			func() tlv.RecordT[tlv.TlvType7, lnwire.IPV6Addrs] {
				return tlv.NewRecordT[tlv.TlvType7](
					lnwire.IPV6Addrs{{
						IP:   net.ParseIP("2001:db8::1"),
						Port: 9735,
					}},
				)
			},
		),
		TorV3Addrs: genOpt(t, "tor",
			func() tlv.RecordT[tlv.TlvType9, lnwire.TorV3Addrs] {
				return tlv.NewRecordT[tlv.TlvType9](
					lnwire.TorV3Addrs{{
						OnionService: torV3Host,
						Port:         9735,
					}},
				)
			},
		),
		DNSHostNames: genOpt(t, "dns",
			func() tlv.RecordT[tlv.TlvType11, lnwire.DNSAddrs] {
				return tlv.NewRecordT[tlv.TlvType11](
					lnwire.DNSAddrs{{
						Hostname: "node.example.com",
						Port:     9735,
					}},
				)
			},
		),
		Signature:         tlv.NewRecordT[tlv.TlvType240](genSig(t, "sig")),
		ExtraSignedFields: genExtra(t),
	}
}

// torV3Host is a well-formed v3 onion address.
const torV3Host = "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd" +
	".onion"

// messageCases pairs each message's generator with a constructor of the empty
// message to decode into.
var messageCases = []struct {
	name  string
	gen   func(*rapid.T) lnwire.Message
	empty func() lnwire.Message
}{
	{
		"channel_announcement_2", genChannelAnnouncement,
		func() lnwire.Message { return &ChannelAnnouncement2{} },
	},
	{
		"announcement_signatures_2", genAnnounceSignatures,
		func() lnwire.Message { return &AnnounceSignatures2{} },
	},
	{
		"channel_update_2", genChannelUpdate,
		func() lnwire.Message { return &ChannelUpdate2{} },
	},
	{
		"channel_update_batch", genChannelUpdateBatch,
		func() lnwire.Message { return &ChannelUpdateBatch{} },
	},
	{
		"node_announcement_2", genNodeAnnouncement,
		func() lnwire.Message { return &NodeAnnouncement2{} },
	},
}

// encode returns the message's body, without the 2-byte type.
func encode(t require.TestingT, msg lnwire.Message) []byte {
	var buf bytes.Buffer
	require.NoError(t, msg.Encode(&buf, 0))

	return buf.Bytes()
}

// TestMessageRoundTrip checks, for every message, that decoding an encoded
// message gives back the message, and that the decoded message encodes to
// the same bytes. The second half is what keeps a signature valid when a
// node relays a message that carries records it does not know.
func TestMessageRoundTrip(t *testing.T) {
	t.Parallel()

	for _, tc := range messageCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rapid.Check(t, func(t *rapid.T) {
				msg := tc.gen(t)
				wire := encode(t, msg)

				decoded := tc.empty()
				require.NoError(t, decoded.Decode(
					bytes.NewReader(wire), 0,
				))
				require.Equal(t, msg, decoded)
				require.Equal(t, wire, encode(t, decoded))
			})
		})
	}
}

// TestRequiredRecords checks that each message refuses to decode when any
// one of its compulsory records is missing, and decodes when only optional
// ones are.
func TestRequiredRecords(t *testing.T) {
	t.Parallel()

	required := map[string][]tlv.Type{
		"channel_announcement_2":    {4, 6, 8, 10, 12, 14, 18, 240, 242},
		"announcement_signatures_2": {0, 2, 4, 6},
		"channel_update_2":          {2, 4},
		"channel_update_batch":      {2, 4, 6, 8, 240},
		"node_announcement_2":       {0, 2, 4, 6, 240},
	}

	for _, tc := range messageCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rapid.Check(t, func(t *rapid.T) {
				msg := tc.gen(t).(lnwire.PureTLVMessage)
				records := msg.AllRecords()
				drop := rapid.IntRange(0, len(records)-1).Draw(
					t, "drop",
				)
				dropped := records[drop].Type()

				var buf bytes.Buffer
				require.NoError(t, lnwire.EncodeRecordsTo(
					&buf, append(
						records[:drop:drop],
						records[drop+1:]...,
					),
				))

				err := tc.empty().Decode(&buf, 0)
				isRequired := false
				for _, typ := range required[tc.name] {
					isRequired = isRequired ||
						typ == dropped
				}
				if isRequired {
					require.ErrorIs(t, err, ErrRecord)
				} else {
					require.NoError(t, err)
				}
			})
		})
	}
}

// TestUnknownTypes checks what each message does with a record it does not
// know. An even type fails the decode, in the signed range and outside it. An
// odd type in the signed range is kept and written back. An odd type outside
// the signed range is dropped, since no signature covers it.
func TestUnknownTypes(t *testing.T) {
	t.Parallel()

	for _, tc := range messageCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rapid.Check(t, func(t *rapid.T) {
				msg := tc.gen(t).(lnwire.PureTLVMessage)
				wire := encode(t, msg.(lnwire.Message))

				with := func(typ uint64) *bytes.Buffer {
					unknown := tlv.MapToRecords(
						map[uint64][]byte{typ: {7}},
					)
					records := append(
						msg.AllRecords(), unknown...,
					)
					tlv.SortRecords(records)

					var buf bytes.Buffer
					require.NoError(
						t, lnwire.EncodeRecordsTo(
							&buf, records,
						),
					)

					return &buf
				}

				for _, typ := range []uint64{200, 500} {
					err := tc.empty().Decode(with(typ), 0)
					require.ErrorIs(t, err, ErrRecord)
				}

				kept := with(201)
				want := bytes.Clone(kept.Bytes())
				decoded := tc.empty()
				require.NoError(t, decoded.Decode(kept, 0))
				require.Equal(t, want, encode(t, decoded))

				decoded = tc.empty()
				require.NoError(t, decoded.Decode(with(501), 0))
				require.Equal(t, wire, encode(t, decoded))
			})
		})
	}
}

// TestNodeID checks the node id against the tagged hash written out by hand,
// and that an unknown odd record changes it.
func TestNodeID(t *testing.T) {
	t.Parallel()

	id := NewIdentityRecord(P521Key{1}, ShrincsKey{2})

	// Type 0, length 67, the key; type 2, length 48, the key.
	want := append([]byte{0, P521KeySize, 1}, make([]byte, 66)...)
	want = append(want, 2, ShrincsKeySize, 2)
	want = append(want, make([]byte, 47)...)

	raw, err := id.Serialize()
	require.NoError(t, err)
	require.Equal(t, want, raw)

	tag := sha256.Sum256([]byte("lightning/node_id"))
	h := sha256.New()
	h.Write(tag[:])
	h.Write(tag[:])
	h.Write(want)

	nodeID, err := id.NodeID()
	require.NoError(t, err)
	require.Equal(t, h.Sum(nil), nodeID[:])

	id.Extra = map[uint64][]byte{3: {9}}
	other, err := id.NodeID()
	require.NoError(t, err)
	require.NotEqual(t, nodeID, other)
}

// decodeValue decodes raw as the value of the given record.
func decodeValue(record tlv.Record, raw []byte) error {
	return record.Decode(bytes.NewReader(raw), uint64(len(raw)))
}

// TestMalformedRecords checks that each record refuses a value that does not
// have its form.
func TestMalformedRecords(t *testing.T) {
	t.Parallel()

	var (
		p521    P521Key
		shrincs ShrincsKey
		sig     SigField
		funding FundingKeys
		kem     KemKeys
		proof   BatchProof
		id      IdentityRecord
		sciddir tlv.RecordT[tlv.TlvType2, lnwire.SciddirIntro]
	)

	// Fixed-size values of the wrong length, one byte short and one long.
	for _, n := range []int{P521KeySize - 1, P521KeySize + 1} {
		err := decodeValue(p521.Record(), make([]byte, n))
		require.ErrorIs(t, err, ErrRecord)
	}
	for _, n := range []int{ShrincsKeySize - 1, ShrincsKeySize + 1} {
		err := decodeValue(shrincs.Record(), make([]byte, n))
		require.ErrorIs(t, err, ErrRecord)
	}
	for _, n := range []int{FundingKeysSize - 1, FundingKeysSize + 1} {
		err := decodeValue(funding.Record(), make([]byte, n))
		require.ErrorIs(t, err, ErrRecord)
	}
	for _, n := range []int{8, 10} {
		err := decodeValue(*sciddirRecord(&sciddir), make([]byte, n))
		require.ErrorIs(t, err, ErrRecord)
	}

	// A sciddir whose first byte is not a direction.
	require.Error(t, decodeValue(
		*sciddirRecord(&sciddir), append([]byte{2}, make([]byte, 8)...),
	))
	sciddir.Val.Direction = 2
	var buf bytes.Buffer
	require.ErrorIs(t, sciddirRecord(&sciddir).Encode(&buf), ErrRecord)

	// A signature field with no scheme byte.
	require.ErrorIs(t, decodeValue(sig.Record(), nil), ErrRecord)

	// A KEM key cut inside its header, and one cut inside its key.
	require.ErrorIs(
		t, decodeValue(kem.Record(), make([]byte, 4)), ErrRecord,
	)
	require.ErrorIs(
		t, decodeValue(kem.Record(), []byte{0, 0, 1, 0, 2, 0xaa}),
		ErrRecord,
	)

	// A KEM key too long for its 16-bit length.
	kem = KemKeys{{PublicKey: make([]byte, 1<<16)}}
	kemRecord := kem.Record()
	require.ErrorIs(t, kemRecord.Encode(&buf), ErrRecord)

	// A batch proof with no index, and one with a partial hash.
	require.ErrorIs(
		t, decodeValue(proof.Record(), make([]byte, 1)), ErrRecord,
	)
	require.ErrorIs(
		t, decodeValue(proof.Record(), make([]byte, 2+HashSize+1)),
		ErrRecord,
	)

	// An identity record with a key missing, and one with an unknown even
	// type.
	zero := NewIdentityRecord(P521Key{}, ShrincsKey{})
	good, err := zero.Serialize()
	require.NoError(t, err)
	require.NoError(t, decodeValue(id.Record(), good))
	require.ErrorIs(
		t, decodeValue(id.Record(), good[:2+P521KeySize]), ErrRecord,
	)
	require.ErrorIs(
		t, decodeValue(id.Record(), append(good, 4, 1, 0)), ErrRecord,
	)
}
