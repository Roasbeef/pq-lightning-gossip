package main

import (
	"bytes"
	"fmt"
	"math"
	"math/bits"
	"net"
	"strconv"
	"strings"

	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/tlv"
	pqgossip "github.com/roasbeef/pq-lightning-gossip"
)

// Constants copied from sources.
const (
	// shrincsSLSig is SHRINCS_SL_SIGNATURE_SIZE, from SHRINCS.md at
	// f6ec72b, "Derived Constants".
	shrincsSLSig = 5777

	// shrincsSFMin is SHRINCS_SF_SIGNATURE_SIZE_MIN, from the same place.
	shrincsSFMin = 548

	// shrincsSFMax is SHRINCS_SF_SIGNATURE_SIZE_MAX, from the same place.
	shrincsSFMax = 4619

	// wotsCChainsSize is WOTS_C_CHAINS_SIZE, from the same place.
	wotsCChainsSize = 512

	// fxmssIndexBits is the width of a leaf index, from `shrincs_sign`.
	fxmssIndexBits = 64

	// mlkem768PK is the length of an ML-KEM-768 public key, from
	// `make sizes` in pq-sphinx (cmd/onionsize) on 2026-12-07.
	mlkem768PK = 1184

	// p521MLKEM768PK is the length of a DHKEM-P521+ML-KEM-768 public key,
	// from the same output.
	p521MLKEM768PK = 1251

	// maxMessage is the largest message of BOLT 1, including the 2-byte
	// type.
	maxMessage = 65535
)

// Assumptions. The base-layer proposal fixes none of these. The lengths of a
// P-521 key and signature are assumptions too, and are constants of package
// pqgossip.
const (
	// musigAggSig is the length of a MuSig2 aggregate signature on P-521,
	// which no document specifies. It is assumed to be as long as a plain
	// P-521 signature.
	musigAggSig = pqgossip.P521SigSize

	// musigPartial is the length of a MuSig2 partial signature on P-521,
	// assumed to be one 66-byte scalar.
	musigPartial = 66

	// nodeKeyDepth is the depth of the balanced tree of the node key's
	// stateful half.
	nodeKeyDepth = 16

	// fundingKeyDepth is the depth of a funding key's stateful tree. It is
	// illustrative: the channel design fixes no depth.
	fundingKeyDepth = 16
)

// Illustrative message contents, which move a size by a few bytes at most.
const (
	// capacitySat is the announced channel's capacity.
	capacitySat = 10_000_000

	// htlcMaxMsat is the update's largest HTLC.
	htlcMaxMsat = 9_900_000_000

	// cltvDelta is not the default of 80, so the field is sent.
	cltvDelta = 144

	// feePPM is not the default of 1, so the field is sent.
	feePPM = 500

	// featuresLen is the length of the node's feature vector.
	featuresLen = 6

	// aliasLen is the length of the node's alias.
	aliasLen = 16

	// graphChannels is a round number of channels, as in
	// docs/signatures.md.
	graphChannels = 50_000
)

// shrincsStateful returns the size of a stateful SHRINCS signature from a
// leaf at the given depth. From `shrincs_sign`: the indicator byte, the
// 16-byte randomizer, the leaf index in ceil(min(depth, 64) / 8) bytes, then
// the FXMSS signature of 2 + WOTS_C_CHAINS_SIZE + 16 * depth bytes.
func shrincsStateful(depth int) int {
	indexBytes := (min(depth, fxmssIndexBits) + 7) / 8

	return 1 + 16 + indexBytes + 2 + wotsCChainsSize + 16*depth
}

// p521Part says how the P-521 funding keys sign in a funding proof.
type p521Part int

const (
	// p521None is a proof with no P-521 signature.
	p521None p521Part = iota

	// p521Agg is one aggregate signature of the two P-521 funding keys.
	p521Agg

	// p521Sep is one signature per P-521 funding key.
	p521Sep
)

// proof is one way to prove control of the funding keys: the P-521 part, and
// the length of each node's SHRINCS funding signature, or zero for none.
type proof struct {
	p521    p521Part
	shrincs int
}

// scheme is one signature column of the tables: the scheme of the node
// signatures, their length after the scheme byte, and the funding proof that
// goes with them.
type scheme struct {
	name    string
	id      pqgossip.SigScheme
	sigLen  int
	funding proof
}

// option is one row of the funding-proof comparison.
type option struct {
	label   string
	id      pqgossip.SigScheme
	sigLen  int
	funding proof
}

// kemCase is one choice of KEM keys in node_announcement_2.
type kemCase struct {
	label string
	keys  []int
}

// sig returns a signature field of the given scheme and signature length.
// The bytes are zero, since only the length matters here.
func sig(id pqgossip.SigScheme, n int) pqgossip.SigField {
	return pqgossip.SigField{Scheme: id, Sig: make([]byte, n)}
}

// optSig returns a set optional signature record.
func optSig[T tlv.TlvType](id pqgossip.SigScheme,
	n int) tlv.OptionalRecordT[T, pqgossip.SigField] {

	return tlv.SomeRecordT(tlv.NewRecordT[T](sig(id, n)))
}

// identity returns an identity record with zero keys.
func identity() pqgossip.IdentityRecord {
	return pqgossip.NewIdentityRecord(
		pqgossip.P521Key{}, pqgossip.ShrincsKey{},
	)
}

// wireSize returns the length of msg on the wire, including its 2-byte type.
// lnwire.WriteMessage refuses a message over BOLT 1's limit.
func wireSize(msg lnwire.Message) (int, error) {
	var buf bytes.Buffer

	return lnwire.WriteMessage(&buf, msg, 0)
}

// recordsSize returns the length of the given records on the wire.
func recordsSize(records ...tlv.RecordProducer) (int, error) {
	var buf bytes.Buffer
	err := lnwire.EncodeRecordsTo(
		&buf, lnwire.ProduceRecordsSorted(records...),
	)

	return buf.Len(), err
}

// channelAnnouncement returns a channel_announcement_2 of this design.
func channelAnnouncement(id pqgossip.SigScheme, sigLen int,
	f proof) *pqgossip.ChannelAnnouncement2 {

	msg := &pqgossip.ChannelAnnouncement2{
		ShortChannelID: tlv.NewRecordT[tlv.TlvType4](
			lnwire.ShortChannelID{},
		),
		Capacity: tlv.NewPrimitiveRecord[tlv.TlvType6, uint64](
			capacitySat,
		),
		Identity1: tlv.NewRecordT[tlv.TlvType8](identity()),
		Identity2: tlv.NewRecordT[tlv.TlvType10](identity()),
		FundingKeys1: tlv.NewRecordT[tlv.TlvType12](
			pqgossip.FundingKeys{},
		),
		FundingKeys2: tlv.NewRecordT[tlv.TlvType14](
			pqgossip.FundingKeys{},
		),
		Outpoint: tlv.NewRecordT[tlv.TlvType18](lnwire.OutPoint{}),
		NodeSignature1: tlv.NewRecordT[tlv.TlvType240](
			sig(id, sigLen),
		),
		NodeSignature2: tlv.NewRecordT[tlv.TlvType242](
			sig(id, sigLen),
		),
	}

	switch f.p521 {
	case p521Agg:
		msg.P521FundingSignature = optSig[tlv.TlvType244](
			pqgossip.SchemeP521, musigAggSig,
		)
	case p521Sep:
		msg.P521FundingSignature = optSig[tlv.TlvType244](
			pqgossip.SchemeP521, 2*pqgossip.P521SigSize,
		)
	case p521None:
	}
	if f.shrincs != 0 {
		msg.ShrincsFundingSignature1 = optSig[tlv.TlvType246](
			pqgossip.SchemeShrincs, f.shrincs,
		)
		msg.ShrincsFundingSignature2 = optSig[tlv.TlvType248](
			pqgossip.SchemeShrincs, f.shrincs,
		)
	}

	return msg
}

// fundingProofSize returns the bytes of the funding-proof records of a
// channel_announcement_2.
func fundingProofSize(f proof) (int, error) {
	msg := channelAnnouncement(pqgossip.SchemeP521, 0, f)

	var records []tlv.RecordProducer
	lnwire.AddOpt(&records, msg.P521FundingSignature)
	lnwire.AddOpt(&records, msg.ShrincsFundingSignature1)
	lnwire.AddOpt(&records, msg.ShrincsFundingSignature2)

	return recordsSize(records...)
}

// announcementSignatures returns an announcement_signatures_2 of this design.
func announcementSignatures(id pqgossip.SigScheme, sigLen int,
	f proof) *pqgossip.AnnounceSignatures2 {

	msg := &pqgossip.AnnounceSignatures2{
		ChannelID: tlv.NewRecordT[tlv.TlvType0](lnwire.ChannelID{}),
		ShortChannelID: tlv.NewRecordT[tlv.TlvType2](
			lnwire.ShortChannelID{},
		),
		NodeSignature: tlv.NewRecordT[tlv.TlvType4](sig(id, sigLen)),
		FundingTxID: tlv.NewPrimitiveRecord[tlv.TlvType6](
			[32]byte{},
		),
	}

	switch f.p521 {
	case p521Agg:
		msg.P521FundingSignature = optSig[tlv.TlvType8](
			pqgossip.SchemeP521, musigPartial,
		)
	case p521Sep:
		msg.P521FundingSignature = optSig[tlv.TlvType8](
			pqgossip.SchemeP521, pqgossip.P521SigSize,
		)
	case p521None:
	}
	if f.shrincs != 0 {
		msg.ShrincsFundingSignature = optSig[tlv.TlvType10](
			pqgossip.SchemeShrincs, f.shrincs,
		)
	}

	return msg
}

// channelUpdate returns a channel_update_2 of this design with neither a
// signature nor a batch proof. The zero short_channel_id is direction 0 of
// channel 0.
func channelUpdate() *pqgossip.ChannelUpdate2 {
	return &pqgossip.ChannelUpdate2{
		BlockHeight: tlv.NewPrimitiveRecord[tlv.TlvType4, uint32](0),
		CLTVExpiryDelta: tlv.SomeRecordT(
			tlv.NewPrimitiveRecord[tlv.TlvType10, uint16](
				cltvDelta,
			),
		),
		HTLCMaximumMsat: tlv.SomeRecordT(
			tlv.NewPrimitiveRecord[tlv.TlvType14, uint64](
				htlcMaxMsat,
			),
		),
		FeeProportionalMillionths: tlv.SomeRecordT(
			tlv.NewPrimitiveRecord[tlv.TlvType18, uint32](feePPM),
		),
	}
}

// signedUpdate returns a channel_update_2 with its own signature.
func signedUpdate(id pqgossip.SigScheme, sigLen int) *pqgossip.ChannelUpdate2 {
	msg := channelUpdate()
	msg.Signature = optSig[tlv.TlvType240](id, sigLen)

	return msg
}

// batchDepth returns the length of the Merkle path for a batch of n updates.
func batchDepth(n int) int {
	if n <= 1 {
		return 0
	}

	return bits.Len(uint(n - 1))
}

// batchProof returns the batch proof of an update in a batch of n.
func batchProof(n int) pqgossip.BatchProof {
	return pqgossip.BatchProof{
		Path: make([][pqgossip.HashSize]byte, batchDepth(n)),
	}
}

// batchedUpdate returns a channel_update_2 that carries a batch proof for a
// batch of n updates.
func batchedUpdate(n int) *pqgossip.ChannelUpdate2 {
	msg := channelUpdate()
	msg.BatchProof = tlv.SomeRecordT(
		tlv.NewRecordT[tlv.TlvType242](batchProof(n)),
	)

	return msg
}

// updateBatch returns a channel_update_batch.
func updateBatch(id pqgossip.SigScheme, sigLen int) *pqgossip.ChannelUpdateBatch {
	return &pqgossip.ChannelUpdateBatch{
		NodeID:      tlv.NewPrimitiveRecord[tlv.TlvType2]([32]byte{}),
		BlockHeight: tlv.NewPrimitiveRecord[tlv.TlvType4, uint32](0),
		UpdateRoot:  tlv.NewPrimitiveRecord[tlv.TlvType6]([32]byte{}),
		UpdateCount: tlv.NewPrimitiveRecord[tlv.TlvType8, uint16](0),
		Signature:   tlv.NewRecordT[tlv.TlvType240](sig(id, sigLen)),
	}
}

// features returns a feature vector that serializes to featuresLen bytes.
func features() lnwire.RawFeatureVector {
	return *lnwire.NewRawFeatureVector(
		lnwire.FeatureBit(8*featuresLen - 1),
	)
}

// alias returns an alias of aliasLen bytes.
func alias() lnwire.NodeAlias2 {
	return lnwire.NodeAlias2(strings.Repeat("a", aliasLen))
}

// ipv4 returns one IPv4 address.
func ipv4() lnwire.IPV4Addrs {
	return lnwire.IPV4Addrs{{IP: net.IPv4(127, 0, 0, 1), Port: 9735}}
}

// nodeAnnouncement returns a node_announcement_2 of this design that
// advertises KEM keys of the given lengths.
func nodeAnnouncement(id pqgossip.SigScheme, sigLen int,
	keys []int) *pqgossip.NodeAnnouncement2 {

	var kemKeys pqgossip.KemKeys
	for _, n := range keys {
		kemKeys = append(kemKeys, pqgossip.KemKey{
			PublicKey: make([]byte, n),
		})
	}

	return &pqgossip.NodeAnnouncement2{
		Features: tlv.NewRecordT[tlv.TlvType0](features()),
		Color: tlv.SomeRecordT(
			tlv.NewRecordT[tlv.TlvType1](lnwire.Color{}),
		),
		BlockHeight: tlv.NewPrimitiveRecord[tlv.TlvType2, uint32](0),
		Alias: tlv.SomeRecordT(
			tlv.NewRecordT[tlv.TlvType3](alias()),
		),
		Identity: tlv.NewRecordT[tlv.TlvType4](identity()),
		IPV4Addrs: tlv.SomeRecordT(
			tlv.NewRecordT[tlv.TlvType5](ipv4()),
		),
		KemKeys:   tlv.NewRecordT[tlv.TlvType6](kemKeys),
		Signature: tlv.NewRecordT[tlv.TlvType240](sig(id, sigLen)),
	}
}

// schnorrSig returns a zero BIP 340 signature in lnwire's form.
func schnorrSig() (lnwire.Sig, error) {
	return lnwire.NewSigFromSchnorrRawSignature(make([]byte, 64))
}

// pr1371ChannelAnnouncement returns PR 1371's channel_announcement_2 with the
// bitcoin keys set.
func pr1371ChannelAnnouncement() (*lnwire.ChannelAnnouncement2, error) {
	s, err := schnorrSig()
	if err != nil {
		return nil, err
	}

	return &lnwire.ChannelAnnouncement2{
		ShortChannelID: tlv.NewRecordT[tlv.TlvType4](
			lnwire.ShortChannelID{},
		),
		Capacity: tlv.NewPrimitiveRecord[tlv.TlvType6, uint64](
			capacitySat,
		),
		NodeID1: tlv.NewPrimitiveRecord[tlv.TlvType8]([33]byte{}),
		NodeID2: tlv.NewPrimitiveRecord[tlv.TlvType10]([33]byte{}),
		BitcoinKey1: tlv.SomeRecordT(
			tlv.NewPrimitiveRecord[tlv.TlvType12]([33]byte{}),
		),
		BitcoinKey2: tlv.SomeRecordT(
			tlv.NewPrimitiveRecord[tlv.TlvType14]([33]byte{}),
		),
		Outpoint:  tlv.NewRecordT[tlv.TlvType18](lnwire.OutPoint{}),
		Signature: tlv.NewRecordT[tlv.TlvType240](s),
	}, nil
}

// pr1371AnnouncementSignatures returns PR 1371's announcement_signatures_2.
func pr1371AnnouncementSignatures() *lnwire.AnnounceSignatures2 {
	return lnwire.NewAnnSigs2(
		lnwire.ChannelID{}, lnwire.ShortChannelID{},
		lnwire.AnnouncementSigPair{}, [32]byte{},
	)
}

// pr1371ChannelUpdate returns PR 1371's channel_update_2 with the contents of
// channelUpdate.
func pr1371ChannelUpdate() (*lnwire.ChannelUpdate2, error) {
	s, err := schnorrSig()
	if err != nil {
		return nil, err
	}

	return &lnwire.ChannelUpdate2{
		BlockHeight: tlv.NewPrimitiveRecord[tlv.TlvType4, uint32](0),
		CLTVExpiryDelta: tlv.SomeRecordT(
			tlv.NewPrimitiveRecord[tlv.TlvType10, uint16](
				cltvDelta,
			),
		),
		HTLCMaximumMsat: tlv.SomeRecordT(
			tlv.NewPrimitiveRecord[
				tlv.TlvType14, lnwire.MilliSatoshi,
			](htlcMaxMsat),
		),
		FeeProportionalMillionths: tlv.SomeRecordT(
			tlv.NewPrimitiveRecord[tlv.TlvType18, uint32](feePPM),
		),
		Signature: tlv.NewRecordT[tlv.TlvType240](s),
	}, nil
}

// pr1371NodeAnnouncement returns PR 1371's node_announcement_2 with the
// contents of nodeAnnouncement.
func pr1371NodeAnnouncement() (*lnwire.NodeAnnouncement2, error) {
	s, err := schnorrSig()
	if err != nil {
		return nil, err
	}

	return &lnwire.NodeAnnouncement2{
		Features: tlv.NewRecordT[tlv.TlvType0](features()),
		Color: tlv.SomeRecordT(
			tlv.NewRecordT[tlv.TlvType1](lnwire.Color{}),
		),
		BlockHeight: tlv.NewPrimitiveRecord[tlv.TlvType2, uint32](0),
		Alias: tlv.SomeRecordT(
			tlv.NewRecordT[tlv.TlvType3](alias()),
		),
		NodeID: tlv.NewPrimitiveRecord[tlv.TlvType4]([33]byte{}),
		IPV4Addrs: tlv.SomeRecordT(
			tlv.NewRecordT[tlv.TlvType5](ipv4()),
		),
		Signature: tlv.NewRecordT[tlv.TlvType240](s),
	}, nil
}

// comma formats n with thousands separators.
func comma(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}

	return s
}

// megabytes formats a byte count as whole megabytes.
func megabytes(n int) string {
	return comma(int(math.RoundToEven(float64(n)/1e6))) + " MB"
}

// table renders a markdown table with a left column and the rest aligned
// right.
func table(header []string, rows [][]string) string {
	var out strings.Builder
	out.WriteString("| " + strings.Join(header, " | ") + " |\n")
	out.WriteString("|---|" + strings.Repeat("---:|", len(header)-1))
	for _, row := range rows {
		out.WriteString("\n| " + strings.Join(row, " | ") + " |")
	}

	return out.String()
}

// sizer collects sizes and keeps the first error, so that the report reads
// as the tables it prints.
type sizer struct {
	err error
}

// msg returns the wire size of a message.
func (s *sizer) msg(msg lnwire.Message, err error) int {
	if s.err == nil {
		s.err = err
	}
	if s.err != nil {
		return 0
	}

	var n int
	n, s.err = wireSize(msg)

	return n
}

// num records err and returns n.
func (s *sizer) num(n int, err error) int {
	if s.err == nil {
		s.err = err
	}

	return n
}

// report returns every table, as markdown.
func report() (string, error) {
	if shrincsStateful(1) != shrincsSFMin ||
		shrincsStateful(255) != shrincsSFMax {

		return "", fmt.Errorf("the stateful signature formula " +
			"disagrees with the SHRINCS constants")
	}

	var (
		sfNode    = shrincsStateful(nodeKeyDepth)
		sfFunding = shrincsStateful(fundingKeyDepth)
		p521Sig   = pqgossip.P521SigSize
	)

	// The signature columns, each with the funding proof that goes with
	// it.
	schemes := []scheme{
		{
			"Phase one: P-521", pqgossip.SchemeP521, p521Sig,
			proof{p521Agg, 0},
		},
		{
			"Phase two: SHRINCS stateful", pqgossip.SchemeShrincs,
			sfNode, proof{p521None, sfFunding},
		},
		{
			"Phase two: SHRINCS stateless", pqgossip.SchemeShrincs,
			shrincsSLSig, proof{p521None, shrincsSLSig},
		},
		{
			"Hybrid, stateful", pqgossip.SchemeHybrid,
			p521Sig + sfNode, proof{p521Agg, sfFunding},
		},
		{
			"Hybrid, stateless", pqgossip.SchemeHybrid,
			p521Sig + shrincsSLSig, proof{p521Agg, shrincsSLSig},
		},
	}

	// The funding-proof options compared in the spec, each with the node
	// signature that goes with it. Phase-two rows use the stateful hybrid
	// node signature.
	hybrid := p521Sig + sfNode
	options := []option{
		{
			"P-521 aggregate", pqgossip.SchemeP521, p521Sig,
			proof{p521Agg, 0},
		},
		{
			"P-521 separate", pqgossip.SchemeP521, p521Sig,
			proof{p521Sep, 0},
		},
		{
			"P-521 aggregate, SHRINCS stateful",
			pqgossip.SchemeHybrid, hybrid,
			proof{p521Agg, sfFunding},
		},
		{
			"P-521 aggregate, SHRINCS stateless",
			pqgossip.SchemeHybrid, hybrid,
			proof{p521Agg, shrincsSLSig},
		},
		{
			"P-521 aggregate only, hybrid node signatures",
			pqgossip.SchemeHybrid, hybrid, proof{p521Agg, 0},
		},
		{
			"P-521 separate, SHRINCS stateless",
			pqgossip.SchemeHybrid, hybrid,
			proof{p521Sep, shrincsSLSig},
		},
		{
			"SHRINCS stateless only, after the cutover",
			pqgossip.SchemeShrincs, sfNode,
			proof{p521None, shrincsSLSig},
		},
	}

	kemCases := []kemCase{
		{"one ML-KEM-768 key", []int{mlkem768PK}},
		{"two ML-KEM-768 keys", []int{mlkem768PK, mlkem768PK}},
		{"one DHKEM-P521+ML-KEM-768 key", []int{p521MLKEM768PK}},
	}

	var (
		s   sizer
		out []string
	)
	line := func(format string, args ...any) {
		out = append(out, fmt.Sprintf(format, args...))
	}

	// Both are the length of a record's value, measured from the record.
	id := identity()
	idRecord := id.Record()
	fundingRecord := (&pqgossip.FundingKeys{}).Record()

	line("Inputs: P-521 key %d bytes, P-521 signature %d bytes "+
		"(assumed). SHRINCS key %d bytes, stateless signature %s "+
		"bytes, stateful signature %s bytes (balanced tree of depth "+
		"%d). Identity record %d bytes. Funding key record %d bytes. "+
		"MuSig2 on P-521 is assumed to give a %d-byte aggregate "+
		"signature and %d-byte partial signatures. Funding "+
		"signatures are stateful from a tree of depth %d, an "+
		"illustrative choice. Every signature field adds a 1-byte "+
		"scheme identifier.", pqgossip.P521KeySize, p521Sig,
		pqgossip.ShrincsKeySize, comma(shrincsSLSig), comma(sfNode),
		nodeKeyDepth, idRecord.Size(), fundingRecord.Size(),
		musigAggSig, musigPartial, fundingKeyDepth)
	line("")

	line("Signature field, the value of one signature TLV, in bytes.")
	line("")
	var rows [][]string
	for _, sc := range schemes {
		field := sig(sc.id, sc.sigLen)
		record := field.Record()
		rows = append(rows, []string{
			sc.name, comma(int(record.Size())),
		})
	}
	line("%s", table([]string{"Scheme", "Bytes"}, rows))
	line("")

	line("Stateful SHRINCS signature by depth of a balanced tree.")
	line("")
	rows = nil
	for _, d := range []int{8, 12, 16, 20} {
		rows = append(rows, []string{
			strconv.Itoa(d), comma(1 << d),
			comma(shrincsStateful(d)),
		})
	}
	line("%s", table([]string{"Depth", "Signatures", "Bytes"}, rows))
	line("")

	// The sizes of this design's messages, per scheme column.
	var (
		chanAnn  = make([]int, len(schemes))
		annSigs  = make([]int, len(schemes))
		update   = make([]int, len(schemes))
		batch    = make([]int, len(schemes))
		nodeAnn  = make([][]int, len(kemCases))
		largest  int
		oldChan  = s.msg(pr1371ChannelAnnouncement())
		oldSigs  = s.msg(pr1371AnnouncementSignatures(), nil)
		oldUpd   = s.msg(pr1371ChannelUpdate())
		oldNode  = s.msg(pr1371NodeAnnouncement())
		names    []string
		chanRow  = []string{"`channel_announcement_2`", comma(oldChan)}
		sigsRow  = []string{"`announcement_signatures_2`", comma(oldSigs)}
		updRow   = []string{"`channel_update_2`", comma(oldUpd)}
		nodeRows = make([][]string, len(kemCases))
	)
	for i, sc := range schemes {
		names = append(names, sc.name)

		chanAnn[i] = s.msg(
			channelAnnouncement(sc.id, sc.sigLen, sc.funding), nil,
		)
		annSigs[i] = s.msg(
			announcementSignatures(sc.id, sc.sigLen, sc.funding),
			nil,
		)
		update[i] = s.msg(signedUpdate(sc.id, sc.sigLen), nil)
		batch[i] = s.msg(updateBatch(sc.id, sc.sigLen), nil)
		largest = max(largest, chanAnn[i])

		chanRow = append(chanRow, comma(chanAnn[i]))
		sigsRow = append(sigsRow, comma(annSigs[i]))
		updRow = append(updRow, comma(update[i]))
	}
	for k, kc := range kemCases {
		nodeRows[k] = []string{
			"`node_announcement_2`, " + kc.label, comma(oldNode),
		}
		for _, sc := range schemes {
			n := s.msg(
				nodeAnnouncement(sc.id, sc.sigLen, kc.keys),
				nil,
			)
			nodeAnn[k] = append(nodeAnn[k], n)
			nodeRows[k] = append(nodeRows[k], comma(n))
			largest = max(largest, n)
		}
	}

	line("Message sizes in bytes, including the 2-byte type. The " +
		"PR 1371 column is the same message today, with BIP 340 " +
		"signatures, secp256k1 keys and no KEM keys.")
	line("")
	rows = append([][]string{chanRow, sigsRow, updRow}, nodeRows...)
	line("%s", table(append([]string{"Message", "PR 1371"}, names...),
		rows))
	line("")

	line("The largest message above is %s bytes, against a limit of %s.",
		comma(largest), comma(maxMessage))
	line("")

	line("Funding-proof options. The node signatures are " +
		"scheme 0x01 in the first two rows, the stateful hybrid in " +
		"rows three to six, and bare stateful SHRINCS in the last. " +
		"\"Proof\" is the bytes of the funding-proof records in " +
		"`channel_announcement_2`. \"Per node\" is the " +
		"`announcement_signatures_2` each node sends.")
	line("")
	rows = nil
	for _, o := range options {
		rows = append(rows, []string{
			o.label,
			comma(s.num(fundingProofSize(o.funding))),
			comma(s.msg(channelAnnouncement(
				o.id, o.sigLen, o.funding,
			), nil)),
			comma(s.msg(announcementSignatures(
				o.id, o.sigLen, o.funding,
			), nil)),
		})
	}
	line("%s", table([]string{
		"Funding proof", "Proof", "`channel_announcement_2`",
		"Per node",
	}, rows))
	line("")

	line("Per channel: one `channel_announcement_2` and two "+
		"`channel_update_2`, without batching. The last column "+
		"scales to %s channels.", comma(graphChannels))
	line("")
	base := oldChan + 2*oldUpd
	rows = [][]string{{
		"PR 1371", comma(base), megabytes(base * graphChannels),
	}}
	for i, sc := range schemes {
		per := chanAnn[i] + 2*update[i]
		rows = append(rows, []string{
			sc.name, comma(per), megabytes(per * graphChannels),
		})
	}
	line("%s", table([]string{
		"Scheme", "Bytes per channel",
		comma(graphChannels) + " channels",
	}, rows))
	line("")

	line("`channel_update_2` batching: bytes per update for a node " +
		"with n channels, counting the update and its share of one " +
		"`channel_update_batch`. \"Own\" is the unbatched update.")
	line("")
	ns := []int{1, 10, 100, 1000}
	header := []string{"Scheme", "Own"}
	for _, n := range ns {
		header = append(header, "n = "+comma(n))
	}
	rows = nil
	for i, sc := range schemes {
		row := []string{sc.name, comma(update[i])}
		for _, n := range ns {
			per := float64(s.msg(batchedUpdate(n), nil)) +
				float64(batch[i])/float64(n)
			row = append(row, comma(int(math.RoundToEven(per))))
		}
		rows = append(rows, row)
	}
	line("%s", table(header, rows))
	line("")

	line("Batch proof size by n: a 2-byte index and " +
		"ceil(log2 n) path hashes.")
	line("")
	rows = nil
	for _, n := range ns {
		p := batchProof(n)
		record := p.Record()
		rows = append(rows, []string{
			comma(n), strconv.Itoa(batchDepth(n)),
			comma(int(record.Size())),
		})
	}
	line("%s", table([]string{"n", "Path hashes", "Proof bytes"}, rows))
	line("")

	line("Stateful budget of a depth-%d node key (%s signatures) if "+
		"each channel's update is refreshed once a day (an "+
		"illustrative rate), in days.", nodeKeyDepth,
		comma(1<<nodeKeyDepth))
	line("")
	rows = nil
	for _, n := range []int{10, 100, 1000} {
		rows = append(rows, []string{
			comma(n), comma((1 << nodeKeyDepth) / n),
			comma(1 << nodeKeyDepth),
		})
	}
	line("%s", table([]string{"Channels", "Unbatched", "Batched"}, rows))

	return strings.Join(out, "\n"), s.err
}
