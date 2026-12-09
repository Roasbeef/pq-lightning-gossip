package pqgossip

import (
	"bytes"
	"fmt"
	"io"

	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/tlv"
)

// MsgChannelUpdateBatch is the message type of channel_update_batch. It is
// the spec's placeholder. The other four messages keep the types PR 1371
// gives them, which lnwire names.
const MsgChannelUpdateBatch lnwire.MessageType = 273

// decodeRecords reads a TLV stream from r into the given records and returns
// the types that were present, with the raw value of each one that no record
// consumed. It refuses an unknown even type, as BOLT 1 requires of a reader:
// the tlv package leaves that check to its caller.
func decodeRecords(r io.Reader,
	producers ...tlv.RecordProducer) (tlv.TypeMap, error) {

	stream, err := tlv.NewStream(
		lnwire.ProduceRecordsSorted(producers...)...,
	)
	if err != nil {
		return nil, err
	}

	typeMap, err := stream.DecodeWithParsedTypesP2P(r)
	if err != nil {
		return nil, err
	}

	for typ, value := range typeMap {
		// A nil value marks a type that one of the records consumed.
		if value != nil && typ%2 == 0 {
			return nil, fmt.Errorf("%w: unknown even type %d",
				ErrRecord, typ)
		}
	}

	return typeMap, nil
}

// extraProducers returns the producers of the unknown signed-range records a
// message kept from decoding.
func extraProducers(extra lnwire.ExtraSignedFields) []tlv.RecordProducer {
	return lnwire.RecordsAsProducers(tlv.MapToRecords(extra))
}

// ChannelAnnouncement2 announces a channel whose funding output is a tree of
// scripts. Against PR 1371's message it carries the two nodes' identity
// records in place of their public keys, both nodes' funding keys so that a
// verifier can rebuild the leaves, one signature per node in place of a
// single aggregate, and the funding signatures that prove control of the
// funding keys.
type ChannelAnnouncement2 struct {
	// ChainHash is the genesis hash of the chain. Absent means mainnet.
	ChainHash tlv.OptionalRecordT[tlv.TlvType0, [32]byte]

	// Features is the channel's feature vector.
	Features tlv.OptionalRecordT[tlv.TlvType2, lnwire.RawFeatureVector]

	// ShortChannelID locates the funding output in the chain.
	ShortChannelID tlv.RecordT[tlv.TlvType4, lnwire.ShortChannelID]

	// Capacity is the channel's capacity in satoshis.
	Capacity tlv.RecordT[tlv.TlvType6, uint64]

	// Identity1 is the identity record of the node with the lesser id.
	Identity1 tlv.RecordT[tlv.TlvType8, IdentityRecord]

	// Identity2 is the identity record of the node with the greater id.
	Identity2 tlv.RecordT[tlv.TlvType10, IdentityRecord]

	// FundingKeys1 is the funding keys of the first node.
	FundingKeys1 tlv.RecordT[tlv.TlvType12, FundingKeys]

	// FundingKeys2 is the funding keys of the second node.
	FundingKeys2 tlv.RecordT[tlv.TlvType14, FundingKeys]

	// Outpoint is the funding output.
	Outpoint tlv.RecordT[tlv.TlvType18, lnwire.OutPoint]

	// NodeSignature1 is the first node's signature over the signed range.
	NodeSignature1 tlv.RecordT[tlv.TlvType240, SigField]

	// NodeSignature2 is the second node's signature over the signed
	// range.
	NodeSignature2 tlv.RecordT[tlv.TlvType242, SigField]

	// P521FundingSignature is one aggregate P-521 signature of the two
	// P-521 funding keys, or one signature per key in the order of the
	// nodes.
	P521FundingSignature tlv.OptionalRecordT[tlv.TlvType244, SigField]

	// ShrincsFundingSignature1 is a signature under the first node's
	// SHRINCS funding key.
	ShrincsFundingSignature1 tlv.OptionalRecordT[tlv.TlvType246, SigField]

	// ShrincsFundingSignature2 is a signature under the second node's
	// SHRINCS funding key.
	ShrincsFundingSignature2 tlv.OptionalRecordT[tlv.TlvType248, SigField]

	// ExtraSignedFields holds the unknown records of the signed range,
	// which the signatures cover.
	lnwire.ExtraSignedFields
}

// AllRecords returns the message's records in ascending order of type.
//
// NOTE: this is part of the lnwire.PureTLVMessage interface.
func (c *ChannelAnnouncement2) AllRecords() []tlv.Record {
	producers := []tlv.RecordProducer{
		&c.ShortChannelID, tu64Record(&c.Capacity), &c.Identity1,
		&c.Identity2, &c.FundingKeys1, &c.FundingKeys2, &c.Outpoint,
		&c.NodeSignature1, &c.NodeSignature2,
	}
	lnwire.AddOpt(&producers, c.ChainHash)
	lnwire.AddOpt(&producers, c.Features)
	lnwire.AddOpt(&producers, c.P521FundingSignature)
	lnwire.AddOpt(&producers, c.ShrincsFundingSignature1)
	lnwire.AddOpt(&producers, c.ShrincsFundingSignature2)
	producers = append(producers, extraProducers(c.ExtraSignedFields)...)

	return lnwire.ProduceRecordsSorted(producers...)
}

// Encode writes the message's records to w.
//
// NOTE: this is part of the lnwire.Message interface.
func (c *ChannelAnnouncement2) Encode(w *bytes.Buffer, _ uint32) error {
	return lnwire.EncodePureTLVMessage(c, w)
}

// Decode reads the message's records from r.
//
// NOTE: this is part of the lnwire.Message interface.
func (c *ChannelAnnouncement2) Decode(r io.Reader, _ uint32) error {
	var (
		chainHash = c.ChainHash.Zero()
		features  = c.Features.Zero()
		p521      = c.P521FundingSignature.Zero()
		shrincs1  = c.ShrincsFundingSignature1.Zero()
		shrincs2  = c.ShrincsFundingSignature2.Zero()
	)
	typeMap, err := decodeRecords(
		r, &chainHash, &features, &c.ShortChannelID,
		tu64Record(&c.Capacity), &c.Identity1, &c.Identity2,
		&c.FundingKeys1, &c.FundingKeys2, &c.Outpoint,
		&c.NodeSignature1, &c.NodeSignature2, &p521, &shrincs1,
		&shrincs2,
	)
	if err != nil {
		return err
	}

	err = requirePresent(
		typeMap, c.ShortChannelID.TlvType(), c.Capacity.TlvType(),
		c.Identity1.TlvType(), c.Identity2.TlvType(),
		c.FundingKeys1.TlvType(), c.FundingKeys2.TlvType(),
		c.Outpoint.TlvType(), c.NodeSignature1.TlvType(),
		c.NodeSignature2.TlvType(),
	)
	if err != nil {
		return err
	}

	lnwire.SetOptFromMap(typeMap, &c.ChainHash, chainHash)
	lnwire.SetOptFromMap(typeMap, &c.Features, features)
	lnwire.SetOptFromMap(typeMap, &c.P521FundingSignature, p521)
	lnwire.SetOptFromMap(typeMap, &c.ShrincsFundingSignature1, shrincs1)
	lnwire.SetOptFromMap(typeMap, &c.ShrincsFundingSignature2, shrincs2)
	c.ExtraSignedFields = lnwire.ExtraSignedFieldsFromTypeMap(typeMap)

	return nil
}

// MsgType returns the message's type on the wire.
//
// NOTE: this is part of the lnwire.Message interface.
func (c *ChannelAnnouncement2) MsgType() lnwire.MessageType {
	return lnwire.MsgChannelAnnouncement2
}

// AnnounceSignatures2 is what one channel peer sends the other so that the
// two can build the channel's announcement: its node signature over the
// announcement, and its share of the funding signatures.
type AnnounceSignatures2 struct {
	// ChannelID identifies the channel between the two peers.
	ChannelID tlv.RecordT[tlv.TlvType0, lnwire.ChannelID]

	// ShortChannelID locates the funding output in the chain.
	ShortChannelID tlv.RecordT[tlv.TlvType2, lnwire.ShortChannelID]

	// NodeSignature is the sender's signature over the announcement.
	NodeSignature tlv.RecordT[tlv.TlvType4, SigField]

	// FundingTxID is the funding transaction the signatures are for.
	FundingTxID tlv.RecordT[tlv.TlvType6, [32]byte]

	// P521FundingSignature is the sender's partial signature of the P-521
	// aggregate, or its signature under its own P-521 funding key.
	P521FundingSignature tlv.OptionalRecordT[tlv.TlvType8, SigField]

	// ShrincsFundingSignature is the sender's signature under its SHRINCS
	// funding key.
	ShrincsFundingSignature tlv.OptionalRecordT[tlv.TlvType10, SigField]

	// ExtraSignedFields holds the unknown records of the signed range.
	lnwire.ExtraSignedFields
}

// AllRecords returns the message's records in ascending order of type.
//
// NOTE: this is part of the lnwire.PureTLVMessage interface.
func (a *AnnounceSignatures2) AllRecords() []tlv.Record {
	producers := []tlv.RecordProducer{
		&a.ChannelID, &a.ShortChannelID, &a.NodeSignature,
		&a.FundingTxID,
	}
	lnwire.AddOpt(&producers, a.P521FundingSignature)
	lnwire.AddOpt(&producers, a.ShrincsFundingSignature)
	producers = append(producers, extraProducers(a.ExtraSignedFields)...)

	return lnwire.ProduceRecordsSorted(producers...)
}

// Encode writes the message's records to w.
//
// NOTE: this is part of the lnwire.Message interface.
func (a *AnnounceSignatures2) Encode(w *bytes.Buffer, _ uint32) error {
	return lnwire.EncodePureTLVMessage(a, w)
}

// Decode reads the message's records from r.
//
// NOTE: this is part of the lnwire.Message interface.
func (a *AnnounceSignatures2) Decode(r io.Reader, _ uint32) error {
	var (
		p521    = a.P521FundingSignature.Zero()
		shrincs = a.ShrincsFundingSignature.Zero()
	)
	typeMap, err := decodeRecords(
		r, &a.ChannelID, &a.ShortChannelID, &a.NodeSignature,
		&a.FundingTxID, &p521, &shrincs,
	)
	if err != nil {
		return err
	}

	err = requirePresent(
		typeMap, a.ChannelID.TlvType(), a.ShortChannelID.TlvType(),
		a.NodeSignature.TlvType(), a.FundingTxID.TlvType(),
	)
	if err != nil {
		return err
	}

	lnwire.SetOptFromMap(typeMap, &a.P521FundingSignature, p521)
	lnwire.SetOptFromMap(typeMap, &a.ShrincsFundingSignature, shrincs)
	a.ExtraSignedFields = lnwire.ExtraSignedFieldsFromTypeMap(typeMap)

	return nil
}

// MsgType returns the message's type on the wire.
//
// NOTE: this is part of the lnwire.Message interface.
func (a *AnnounceSignatures2) MsgType() lnwire.MessageType {
	return lnwire.MsgAnnounceSignatures2
}

// ChannelUpdate2 is one side's forwarding policy for a channel. It is PR
// 1371's message with the signature as a signature field, and with a second
// way to authenticate it: a proof that the update is a leaf of a batch the
// node signed once.
type ChannelUpdate2 struct {
	// ChainHash is the genesis hash of the chain. Absent means mainnet.
	ChainHash tlv.OptionalRecordT[tlv.TlvType0, [32]byte]

	// ShortChannelID names the channel and, in its direction byte, the
	// side that sent the update.
	ShortChannelID tlv.RecordT[tlv.TlvType2, lnwire.SciddirIntro]

	// BlockHeight orders a channel's updates.
	BlockHeight tlv.RecordT[tlv.TlvType4, uint32]

	// DisabledFlags says in which directions the channel is disabled.
	DisabledFlags tlv.OptionalRecordT[
		tlv.TlvType6, lnwire.ChanUpdateDisableFlags,
	]

	// CLTVExpiryDelta is the blocks the node subtracts from an HTLC's
	// expiry. Absent means 80.
	CLTVExpiryDelta tlv.OptionalRecordT[tlv.TlvType10, uint16]

	// HTLCMinimumMsat is the smallest HTLC the node forwards. Absent
	// means 1.
	HTLCMinimumMsat tlv.OptionalRecordT[tlv.TlvType12, uint64]

	// HTLCMaximumMsat is the largest HTLC the node forwards.
	HTLCMaximumMsat tlv.OptionalRecordT[tlv.TlvType14, uint64]

	// FeeBaseMsat is the node's base fee. Absent means 1000.
	FeeBaseMsat tlv.OptionalRecordT[tlv.TlvType16, uint32]

	// FeeProportionalMillionths is the node's fee rate. Absent means 1.
	FeeProportionalMillionths tlv.OptionalRecordT[tlv.TlvType18, uint32]

	// InboundFeeBaseMsat is the node's inbound base fee.
	InboundFeeBaseMsat tlv.OptionalRecordT[tlv.TlvType20, uint32]

	// InboundFeeProportionalMillionths is the node's inbound fee rate.
	InboundFeeProportionalMillionths tlv.OptionalRecordT[
		tlv.TlvType22, uint32,
	]

	// Signature is the node's own signature over the update. The spec
	// requires exactly one of Signature and BatchProof.
	Signature tlv.OptionalRecordT[tlv.TlvType240, SigField]

	// BatchProof places the update in a batch the node signed.
	BatchProof tlv.OptionalRecordT[tlv.TlvType242, BatchProof]

	// ExtraSignedFields holds the unknown records of the signed range.
	lnwire.ExtraSignedFields
}

// AllRecords returns the message's records in ascending order of type.
//
// NOTE: this is part of the lnwire.PureTLVMessage interface.
func (c *ChannelUpdate2) AllRecords() []tlv.Record {
	producers := []tlv.RecordProducer{
		sciddirRecord(&c.ShortChannelID), &c.BlockHeight,
	}
	lnwire.AddOpt(&producers, c.ChainHash)
	lnwire.AddOpt(&producers, c.DisabledFlags)
	lnwire.AddOpt(&producers, c.CLTVExpiryDelta)
	addOptTU64(&producers, c.HTLCMinimumMsat)
	addOptTU64(&producers, c.HTLCMaximumMsat)
	addOptTU32(&producers, c.FeeBaseMsat)
	addOptTU32(&producers, c.FeeProportionalMillionths)
	addOptTU32(&producers, c.InboundFeeBaseMsat)
	addOptTU32(&producers, c.InboundFeeProportionalMillionths)
	lnwire.AddOpt(&producers, c.Signature)
	lnwire.AddOpt(&producers, c.BatchProof)
	producers = append(producers, extraProducers(c.ExtraSignedFields)...)

	return lnwire.ProduceRecordsSorted(producers...)
}

// Encode writes the message's records to w.
//
// NOTE: this is part of the lnwire.Message interface.
func (c *ChannelUpdate2) Encode(w *bytes.Buffer, _ uint32) error {
	return lnwire.EncodePureTLVMessage(c, w)
}

// Decode reads the message's records from r.
//
// NOTE: this is part of the lnwire.Message interface.
func (c *ChannelUpdate2) Decode(r io.Reader, _ uint32) error {
	var (
		chainHash   = c.ChainHash.Zero()
		disabled    = c.DisabledFlags.Zero()
		cltvDelta   = c.CLTVExpiryDelta.Zero()
		htlcMin     = c.HTLCMinimumMsat.Zero()
		htlcMax     = c.HTLCMaximumMsat.Zero()
		feeBase     = c.FeeBaseMsat.Zero()
		feeRate     = c.FeeProportionalMillionths.Zero()
		inboundBase = c.InboundFeeBaseMsat.Zero()
		inboundRate = c.InboundFeeProportionalMillionths.Zero()
		signature   = c.Signature.Zero()
		batchProof  = c.BatchProof.Zero()
	)
	typeMap, err := decodeRecords(
		r, &chainHash, sciddirRecord(&c.ShortChannelID),
		&c.BlockHeight, &disabled, &cltvDelta, tu64Record(&htlcMin),
		tu64Record(&htlcMax), tu32Record(&feeBase),
		tu32Record(&feeRate), tu32Record(&inboundBase),
		tu32Record(&inboundRate), &signature, &batchProof,
	)
	if err != nil {
		return err
	}

	err = requirePresent(
		typeMap, c.ShortChannelID.TlvType(), c.BlockHeight.TlvType(),
	)
	if err != nil {
		return err
	}

	lnwire.SetOptFromMap(typeMap, &c.ChainHash, chainHash)
	lnwire.SetOptFromMap(typeMap, &c.DisabledFlags, disabled)
	lnwire.SetOptFromMap(typeMap, &c.CLTVExpiryDelta, cltvDelta)
	lnwire.SetOptFromMap(typeMap, &c.HTLCMinimumMsat, htlcMin)
	lnwire.SetOptFromMap(typeMap, &c.HTLCMaximumMsat, htlcMax)
	lnwire.SetOptFromMap(typeMap, &c.FeeBaseMsat, feeBase)
	lnwire.SetOptFromMap(typeMap, &c.FeeProportionalMillionths, feeRate)
	lnwire.SetOptFromMap(typeMap, &c.InboundFeeBaseMsat, inboundBase)
	lnwire.SetOptFromMap(
		typeMap, &c.InboundFeeProportionalMillionths, inboundRate,
	)
	lnwire.SetOptFromMap(typeMap, &c.Signature, signature)
	lnwire.SetOptFromMap(typeMap, &c.BatchProof, batchProof)
	c.ExtraSignedFields = lnwire.ExtraSignedFieldsFromTypeMap(typeMap)

	return nil
}

// MsgType returns the message's type on the wire.
//
// NOTE: this is part of the lnwire.Message interface.
func (c *ChannelUpdate2) MsgType() lnwire.MessageType {
	return lnwire.MsgChannelUpdate2
}

// ChannelUpdateBatch is one signature over the Merkle root of a node's
// current updates. An update that belongs to the batch carries a BatchProof
// in place of its own signature.
type ChannelUpdateBatch struct {
	// ChainHash is the genesis hash of the chain. Absent means mainnet.
	ChainHash tlv.OptionalRecordT[tlv.TlvType0, [32]byte]

	// NodeID is the id of the node that signed the batch.
	NodeID tlv.RecordT[tlv.TlvType2, [32]byte]

	// BlockHeight orders a node's batches.
	BlockHeight tlv.RecordT[tlv.TlvType4, uint32]

	// UpdateRoot is the root of the tree of update leaves.
	UpdateRoot tlv.RecordT[tlv.TlvType6, [32]byte]

	// UpdateCount is the number of updates in the batch.
	UpdateCount tlv.RecordT[tlv.TlvType8, uint16]

	// Signature is the node's signature over the batch.
	Signature tlv.RecordT[tlv.TlvType240, SigField]

	// ExtraSignedFields holds the unknown records of the signed range.
	lnwire.ExtraSignedFields
}

// AllRecords returns the message's records in ascending order of type.
//
// NOTE: this is part of the lnwire.PureTLVMessage interface.
func (c *ChannelUpdateBatch) AllRecords() []tlv.Record {
	producers := []tlv.RecordProducer{
		&c.NodeID, &c.BlockHeight, &c.UpdateRoot, &c.UpdateCount,
		&c.Signature,
	}
	lnwire.AddOpt(&producers, c.ChainHash)
	producers = append(producers, extraProducers(c.ExtraSignedFields)...)

	return lnwire.ProduceRecordsSorted(producers...)
}

// Encode writes the message's records to w.
//
// NOTE: this is part of the lnwire.Message interface.
func (c *ChannelUpdateBatch) Encode(w *bytes.Buffer, _ uint32) error {
	return lnwire.EncodePureTLVMessage(c, w)
}

// Decode reads the message's records from r.
//
// NOTE: this is part of the lnwire.Message interface.
func (c *ChannelUpdateBatch) Decode(r io.Reader, _ uint32) error {
	chainHash := c.ChainHash.Zero()
	typeMap, err := decodeRecords(
		r, &chainHash, &c.NodeID, &c.BlockHeight, &c.UpdateRoot,
		&c.UpdateCount, &c.Signature,
	)
	if err != nil {
		return err
	}

	err = requirePresent(
		typeMap, c.NodeID.TlvType(), c.BlockHeight.TlvType(),
		c.UpdateRoot.TlvType(), c.UpdateCount.TlvType(),
		c.Signature.TlvType(),
	)
	if err != nil {
		return err
	}

	lnwire.SetOptFromMap(typeMap, &c.ChainHash, chainHash)
	c.ExtraSignedFields = lnwire.ExtraSignedFieldsFromTypeMap(typeMap)

	return nil
}

// MsgType returns the message's type on the wire.
//
// NOTE: this is part of the lnwire.Message interface.
func (c *ChannelUpdateBatch) MsgType() lnwire.MessageType {
	return MsgChannelUpdateBatch
}

// NodeAnnouncement2 announces a node. It is PR 1371's message with the
// identity record in place of the node's public key, the node's static KEM
// keys, and the signature as a signature field.
type NodeAnnouncement2 struct {
	// Features is the node's feature vector.
	Features tlv.RecordT[tlv.TlvType0, lnwire.RawFeatureVector]

	// Color is the node's color in maps and graphs.
	Color tlv.OptionalRecordT[tlv.TlvType1, lnwire.Color]

	// BlockHeight orders a node's announcements.
	BlockHeight tlv.RecordT[tlv.TlvType2, uint32]

	// Alias is the node's name in maps and graphs.
	Alias tlv.OptionalRecordT[tlv.TlvType3, lnwire.NodeAlias2]

	// Identity is the node's identity record, which its id is a hash of.
	Identity tlv.RecordT[tlv.TlvType4, IdentityRecord]

	// IPV4Addrs is the node's IPv4 addresses.
	IPV4Addrs tlv.OptionalRecordT[tlv.TlvType5, lnwire.IPV4Addrs]

	// KemKeys is the node's static KEM keys, for the onion and for the
	// transport handshake.
	KemKeys tlv.RecordT[tlv.TlvType6, KemKeys]

	// IPV6Addrs is the node's IPv6 addresses.
	IPV6Addrs tlv.OptionalRecordT[tlv.TlvType7, lnwire.IPV6Addrs]

	// TorV3Addrs is the node's Tor v3 addresses.
	TorV3Addrs tlv.OptionalRecordT[tlv.TlvType9, lnwire.TorV3Addrs]

	// DNSHostNames is the node's DNS host names.
	DNSHostNames tlv.OptionalRecordT[tlv.TlvType11, lnwire.DNSAddrs]

	// Signature is the node's signature over the announcement.
	Signature tlv.RecordT[tlv.TlvType240, SigField]

	// ExtraSignedFields holds the unknown records of the signed range.
	lnwire.ExtraSignedFields
}

// AllRecords returns the message's records in ascending order of type.
//
// NOTE: this is part of the lnwire.PureTLVMessage interface.
func (n *NodeAnnouncement2) AllRecords() []tlv.Record {
	producers := []tlv.RecordProducer{
		&n.Features, &n.BlockHeight, &n.Identity, &n.KemKeys,
		&n.Signature,
	}
	lnwire.AddOpt(&producers, n.Color)
	lnwire.AddOpt(&producers, n.Alias)
	lnwire.AddOpt(&producers, n.IPV4Addrs)
	lnwire.AddOpt(&producers, n.IPV6Addrs)
	lnwire.AddOpt(&producers, n.TorV3Addrs)
	lnwire.AddOpt(&producers, n.DNSHostNames)
	producers = append(producers, extraProducers(n.ExtraSignedFields)...)

	return lnwire.ProduceRecordsSorted(producers...)
}

// Encode writes the message's records to w.
//
// NOTE: this is part of the lnwire.Message interface.
func (n *NodeAnnouncement2) Encode(w *bytes.Buffer, _ uint32) error {
	return lnwire.EncodePureTLVMessage(n, w)
}

// Decode reads the message's records from r.
//
// NOTE: this is part of the lnwire.Message interface.
func (n *NodeAnnouncement2) Decode(r io.Reader, _ uint32) error {
	var (
		color = n.Color.Zero()
		alias = n.Alias.Zero()
		ipv4  = n.IPV4Addrs.Zero()
		ipv6  = n.IPV6Addrs.Zero()
		torV3 = n.TorV3Addrs.Zero()
		dns   = n.DNSHostNames.Zero()
	)
	typeMap, err := decodeRecords(
		r, &n.Features, &color, &n.BlockHeight, &alias, &n.Identity,
		&ipv4, &n.KemKeys, &ipv6, &torV3, &dns, &n.Signature,
	)
	if err != nil {
		return err
	}

	err = requirePresent(
		typeMap, n.Features.TlvType(), n.BlockHeight.TlvType(),
		n.Identity.TlvType(), n.KemKeys.TlvType(),
		n.Signature.TlvType(),
	)
	if err != nil {
		return err
	}

	lnwire.SetOptFromMap(typeMap, &n.Color, color)
	lnwire.SetOptFromMap(typeMap, &n.Alias, alias)
	lnwire.SetOptFromMap(typeMap, &n.IPV4Addrs, ipv4)
	lnwire.SetOptFromMap(typeMap, &n.IPV6Addrs, ipv6)
	lnwire.SetOptFromMap(typeMap, &n.TorV3Addrs, torV3)
	lnwire.SetOptFromMap(typeMap, &n.DNSHostNames, dns)
	n.ExtraSignedFields = lnwire.ExtraSignedFieldsFromTypeMap(typeMap)

	return nil
}

// MsgType returns the message's type on the wire.
//
// NOTE: this is part of the lnwire.Message interface.
func (n *NodeAnnouncement2) MsgType() lnwire.MessageType {
	return lnwire.MsgNodeAnnouncement2
}

// Compile-time checks that every message is an lnwire message and a pure TLV
// stream.
var (
	_ lnwire.Message = (*ChannelAnnouncement2)(nil)
	_ lnwire.Message = (*AnnounceSignatures2)(nil)
	_ lnwire.Message = (*ChannelUpdate2)(nil)
	_ lnwire.Message = (*ChannelUpdateBatch)(nil)
	_ lnwire.Message = (*NodeAnnouncement2)(nil)

	_ lnwire.PureTLVMessage = (*ChannelAnnouncement2)(nil)
	_ lnwire.PureTLVMessage = (*AnnounceSignatures2)(nil)
	_ lnwire.PureTLVMessage = (*ChannelUpdate2)(nil)
	_ lnwire.PureTLVMessage = (*ChannelUpdateBatch)(nil)
	_ lnwire.PureTLVMessage = (*NodeAnnouncement2)(nil)
)
