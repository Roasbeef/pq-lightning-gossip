// Package pqgossip holds the wire encodings of the gossip messages that
// docs/spec/pq-gossip.md defines for channels on a script-tree output: the
// identity record, the signature field, the KEM key list, and the five
// messages built from them.
//
// The package exists so that the sizes the spec quotes are measured from
// serialized messages and not computed by a formula beside them. Each message
// is a pure TLV stream in the sense of BOLTs PR 1371, and is encoded with the
// lnwire and tlv packages of lnd, the same code that encodes PR 1371's
// messages. The command cmd/gossipsize prints the spec's size tables from it.
//
// What is here is the encoding only. Decode parses the records a message
// carries, requires the ones the spec makes compulsory, refuses an unknown
// even type, and keeps the unknown odd records of the signed range, so that a
// decoded message encodes to the same signed bytes it was read from. An
// unknown record outside the signed range is dropped, since no signature
// covers it. The reader rules that relate fields to one another, such as the
// order of the two node ids, the funding root computation and every signature
// check are not implemented. The type numbers, message types and scheme
// identifiers are the spec's placeholders.
package pqgossip
