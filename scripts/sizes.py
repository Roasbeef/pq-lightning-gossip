#!/usr/bin/env python3
"""Computes the message size tables quoted in docs/spec/pq-gossip.md.

Every size in the spec's tables comes from this script, so that no number is
typed by hand. Run `make sizes` to print the tables, and `make check` to
confirm that the copy pasted into the spec is the current output.

The inputs are of three kinds, and each constant below says which:
  * copied from a source (the SHRINCS spec at commit f6ec72b, the pq-sphinx
    size tool, BOLT 1);
  * an assumption about something no source fixes yet (the P-521 signature
    encoding, the Merkle hash size of the new output type);
  * an illustrative choice of message contents (a channel's capacity, a
    node's alias), which only moves a size by a few bytes.
"""

import math
import sys

# ---------------------------------------------------------------------------
# Constants copied from sources.
# ---------------------------------------------------------------------------

# SHRINCS, SHRINCS.md at f6ec72b, "Derived Constants" and `shrincs_sign`.
SHRINCS_PUBKEY = 48
SHRINCS_SL_SIG = 5777  # SHRINCS_SL_SIGNATURE_SIZE.
SHRINCS_SF_MIN = 548  # SHRINCS_SF_SIGNATURE_SIZE_MIN.
SHRINCS_SF_MAX = 4619  # SHRINCS_SF_SIGNATURE_SIZE_MAX.
WOTS_C_CHAINS_SIZE = 512
FXMSS_INDEX_BITS = 64

# ML-KEM-768 and DHKEM-P521+ML-KEM-768 public keys, from `make sizes` in
# pq-sphinx (cmd/onionsize) on 2026-12-07.
MLKEM768_PK = 1184
P521_MLKEM768_PK = 1251

# BOLT 1: the largest message is 65,535 bytes, including the 2-byte type.
MAX_MESSAGE = 65535

# BIP 340 signature and secp256k1 compressed point, for the PR 1371 column.
BIP340_SIG = 64
SECP256K1_POINT = 33

# ---------------------------------------------------------------------------
# Assumptions. The base-layer proposal fixes none of these.
# ---------------------------------------------------------------------------

# A P-521 public key is a 67-byte compressed SEC 1 point, as in pq-sphinx's
# ADR-007. A P-521 signature is a 67-byte compressed nonce point and a
# 66-byte scalar. ECDSA (r, s) or an x-only nonce would be 132 bytes.
P521_PUBKEY = 67
P521_SIG = 133

# MuSig2 on P-521 is not specified anywhere. Assumed: the aggregate signature
# is as long as a plain P-521 signature, and a partial signature is one
# 66-byte scalar.
MUSIG_AGG_SIG = P521_SIG
MUSIG_PARTIAL = 66

# Hashes in a Merkle tree are 32 bytes, as in BIP 341. The size script uses
# them for the batch proofs only.
MERKLE_HASH = 32

# The node key's stateful tree: a balanced tree of this depth.
NODE_KEY_DEPTH = 16

# A funding key's stateful tree, for the sizes of stateful funding signatures.
# Illustrative: the channel design fixes no depth.
FUNDING_KEY_DEPTH = 16

# ---------------------------------------------------------------------------
# Illustrative message contents.
# ---------------------------------------------------------------------------

CAPACITY_SAT = 10_000_000
HTLC_MAX_MSAT = 9_900_000_000
CLTV_DELTA = 144  # Not the default of 80, so the field is sent.
FEE_PPM = 500  # Not the default of 1, so the field is sent.
FEATURES_LEN = 6
ALIAS_LEN = 16
GRAPH_CHANNELS = 50_000  # A round number, as in docs/signatures.md.


def bigsize(n):
    """Returns the length of n as a BOLT 1 BigSize."""
    if n < 0xFD:
        return 1
    if n <= 0xFFFF:
        return 3
    if n <= 0xFFFFFFFF:
        return 5
    return 9


def tu(n):
    """Returns the length of n as a truncated unsigned integer."""
    return 0 if n == 0 else (n.bit_length() + 7) // 8


def tlv(t, length):
    """Returns the length of one TLV record whose value is length bytes."""
    return bigsize(t) + bigsize(length) + length


def message(records):
    """Returns the length of a pure-TLV message: a 2-byte type and records."""
    return 2 + sum(tlv(t, n) for t, n in records)


def shrincs_stateful(depth):
    """Returns the size of a stateful SHRINCS signature from a leaf at depth.

    From `shrincs_sign`: the indicator byte, the 16-byte randomizer R, the
    leaf index in ceil(min(depth, 64) / 8) bytes, then the FXMSS signature of
    2 + WOTS_C_CHAINS_SIZE + 16 * depth bytes.
    """
    index_bytes = math.ceil(min(depth, FXMSS_INDEX_BITS) / 8)
    size = 1 + 16 + index_bytes + 2 + WOTS_C_CHAINS_SIZE + 16 * depth
    assert SHRINCS_SF_MIN <= size <= SHRINCS_SF_MAX
    return size


assert shrincs_stateful(1) == SHRINCS_SF_MIN
assert shrincs_stateful(255) == SHRINCS_SF_MAX

SF_NODE = shrincs_stateful(NODE_KEY_DEPTH)
SF_FUNDING = shrincs_stateful(FUNDING_KEY_DEPTH)

# The signature columns. Each value is the length of the signature bytes
# after the one-byte scheme identifier.
SCHEMES = [
    ("Phase one: P-521", P521_SIG),
    ("Phase two: SHRINCS stateful", SF_NODE),
    ("Phase two: SHRINCS stateless", SHRINCS_SL_SIG),
    ("Hybrid, stateful", P521_SIG + SF_NODE),
    ("Hybrid, stateless", P521_SIG + SHRINCS_SL_SIG),
]

# The funding-key proof that goes with each column above: the P-521 part and
# the SHRINCS part, as defined at funding_records.
FUNDING_PROOF = [
    ("agg", None),
    (None, "sf"),
    (None, "sl"),
    ("agg", "sf"),
    ("agg", "sl"),
]

# The funding-proof options compared in the spec, each with the node
# signature that goes with it: (label, node signature bytes, P-521 part,
# SHRINCS part). Phase-two rows use the stateful hybrid node signature.
OPTIONS = [
    ("P-521 aggregate", P521_SIG, "agg", None),
    ("P-521 separate", P521_SIG, "sep", None),
    ("P-521 aggregate, SHRINCS stateful", P521_SIG + SF_NODE, "agg", "sf"),
    ("P-521 aggregate, SHRINCS stateless", P521_SIG + SF_NODE, "agg", "sl"),
    ("P-521 aggregate only, hybrid node signatures",
     P521_SIG + SF_NODE, "agg", None),
    ("P-521 separate, SHRINCS stateless", P521_SIG + SF_NODE, "sep", "sl"),
    ("SHRINCS stateless only, after the cutover", SF_NODE, None, "sl"),
]

# The identity record: a TLV stream with the P-521 key at type 0 and the
# SHRINCS key at type 2.
IDENTITY_RECORD = tlv(0, P521_PUBKEY) + tlv(2, SHRINCS_PUBKEY)

# One node's funding keys in the announcement: a P-521 key and a SHRINCS key,
# in a fixed layout.
FUNDING_KEYS = P521_PUBKEY + SHRINCS_PUBKEY

OUTPOINT = 32 + 2
SCID = 8
SCIDDIR = 9

# The funding-key proof, as the pair (P-521 part, SHRINCS part). The P-521
# part is "agg" for one aggregate signature, "sep" for one signature per
# funding key, or None. The SHRINCS part is "sf" for stateful signatures
# from the two SHRINCS funding keys, "sl" for stateless ones, or None.
SHRINCS_FUNDING_SIG = {"sf": SF_FUNDING, "sl": SHRINCS_SL_SIG}


def sig_field(sig_len):
    """Returns the value length of a signature TLV: scheme byte and bytes."""
    return 1 + sig_len


def funding_records(p521, shrincs):
    """Returns the funding-proof TLV records of channel_announcement_2."""
    records = []
    if p521 == "agg":
        records.append((244, sig_field(MUSIG_AGG_SIG)))
    elif p521 == "sep":
        records.append((244, sig_field(2 * P521_SIG)))
    if shrincs:
        n = SHRINCS_FUNDING_SIG[shrincs]
        records += [(246, sig_field(n)), (248, sig_field(n))]
    return records


def contribution_records(p521, shrincs):
    """Returns one node's funding records in announcement_signatures_2."""
    records = []
    if p521 == "agg":
        records.append((8, sig_field(MUSIG_PARTIAL)))
    elif p521 == "sep":
        records.append((8, sig_field(P521_SIG)))
    if shrincs:
        records.append((10, sig_field(SHRINCS_FUNDING_SIG[shrincs])))
    return records


def records_size(records):
    """Returns the total length of TLV records."""
    return sum(tlv(t, n) for t, n in records)


def channel_announcement(sig_len, p521, shrincs):
    """Returns the size of channel_announcement_2 under this spec."""
    return message([
        (4, SCID),
        (6, tu(CAPACITY_SAT)),
        (8, IDENTITY_RECORD),
        (10, IDENTITY_RECORD),
        (12, FUNDING_KEYS),
        (14, FUNDING_KEYS),
        (18, OUTPOINT),
        (240, sig_field(sig_len)),
        (242, sig_field(sig_len)),
    ] + funding_records(p521, shrincs))


def channel_announcement_pr1371():
    """Returns the size of PR 1371's channel_announcement_2, bitcoin keys set."""
    return message([
        (4, SCID),
        (6, tu(CAPACITY_SAT)),
        (8, SECP256K1_POINT),
        (10, SECP256K1_POINT),
        (12, SECP256K1_POINT),
        (14, SECP256K1_POINT),
        (18, OUTPOINT),
        (240, BIP340_SIG),
    ])


def announcement_signatures(sig_len, p521, shrincs):
    """Returns the size of announcement_signatures_2 under this spec."""
    return message([
        (0, 32),  # channel_id.
        (2, SCID),
        (4, sig_field(sig_len)),  # node_signature.
        (6, 32),  # funding_txid.
    ] + contribution_records(p521, shrincs))


def announcement_signatures_pr1371():
    """Returns the size of PR 1371's announcement_signatures_2."""
    return message([(0, 32), (2, SCID), (4, 64), (6, 32)])


UPDATE_BODY = [
    (2, SCIDDIR),
    (4, 4),  # block_height.
    (10, 2),  # cltv_expiry_delta.
    (14, tu(HTLC_MAX_MSAT)),
    (18, tu(FEE_PPM)),
]


def channel_update(sig_len):
    """Returns the size of channel_update_2 with its own signature."""
    return message(UPDATE_BODY + [(240, sig_field(sig_len))])


def channel_update_pr1371():
    """Returns the size of PR 1371's channel_update_2."""
    return message(UPDATE_BODY + [(240, BIP340_SIG)])


def batch_depth(n):
    """Returns the Merkle path length for a batch of n updates."""
    return 0 if n <= 1 else math.ceil(math.log2(n))


def channel_update_batched(n):
    """Returns the size of a channel_update_2 that carries a batch proof.

    The proof is a u16 leaf index and the path. The root is not sent: the
    verifier folds the path and looks the result up among the batches it
    holds for the node.
    """
    proof = 2 + MERKLE_HASH * batch_depth(n)
    return message(UPDATE_BODY + [(242, proof)])


def channel_update_batch(sig_len):
    """Returns the size of the channel_update_batch message."""
    return message([
        (2, 32),  # node_id.
        (4, 4),  # block_height.
        (6, 32),  # update_root.
        (8, 2),  # update_count.
        (240, sig_field(sig_len)),
    ])


def kem_entry(pk_len):
    """Returns the length of one kem_keys entry: suite, usage, length, key."""
    return 2 + 1 + 2 + pk_len


NODE_BODY = [
    (0, FEATURES_LEN),
    (1, 3),  # color.
    (2, 4),  # block_height.
    (3, ALIAS_LEN),
    (5, 6),  # One IPv4 address.
]

KEM_CASES = [
    ("one ML-KEM-768 key", [MLKEM768_PK]),
    ("two ML-KEM-768 keys", [MLKEM768_PK, MLKEM768_PK]),
    ("one DHKEM-P521+ML-KEM-768 key", [P521_MLKEM768_PK]),
]


def node_announcement(sig_len, keys):
    """Returns the size of node_announcement_2 under this spec."""
    kem = sum(kem_entry(k) for k in keys)
    return message(NODE_BODY + [
        (4, IDENTITY_RECORD),
        (6, kem),
        (240, sig_field(sig_len)),
    ])


def node_announcement_pr1371():
    """Returns the size of PR 1371's node_announcement_2."""
    return message(NODE_BODY + [(4, SECP256K1_POINT), (240, BIP340_SIG)])


def fmt(n):
    """Formats an integer with thousands separators."""
    return f"{n:,}"


def table(header, rows):
    """Renders a markdown table with a left column and right-aligned rest."""
    out = ["| " + " | ".join(header) + " |"]
    out.append("|---|" + "---:|" * (len(header) - 1))
    for row in rows:
        out.append("| " + " | ".join(row) + " |")
    return "\n".join(out)


def report():
    """Returns every table, as markdown."""
    names = [s[0] for s in SCHEMES]
    sigs = [s[1] for s in SCHEMES]
    out = []

    out.append("Inputs: P-521 key 67 bytes, P-521 signature 133 bytes "
               "(assumed). SHRINCS key 48 bytes, stateless signature "
               f"{fmt(SHRINCS_SL_SIG)} bytes, stateful signature "
               f"{fmt(SF_NODE)} bytes (balanced tree of depth "
               f"{NODE_KEY_DEPTH}). Identity record {IDENTITY_RECORD} "
               f"bytes. Funding key record {FUNDING_KEYS} bytes. "
               "MuSig2 on P-521 is assumed to give a "
               f"{MUSIG_AGG_SIG}-byte aggregate signature and "
               f"{MUSIG_PARTIAL}-byte partial signatures. Funding "
               "signatures are stateful from a tree of depth "
               f"{FUNDING_KEY_DEPTH}, an illustrative choice. Every "
               "signature field adds a 1-byte scheme identifier.")
    out.append("")

    out.append("Signature field, the value of one signature TLV, in bytes.")
    out.append("")
    out.append(table(["Scheme", "Bytes"],
                     [[n, fmt(sig_field(s))] for n, s in SCHEMES]))
    out.append("")

    out.append("Stateful SHRINCS signature by depth of a balanced tree.")
    out.append("")
    rows = []
    for d in (8, 12, 16, 20):
        rows.append([str(d), fmt(2 ** d), fmt(shrincs_stateful(d))])
    out.append(table(["Depth", "Signatures", "Bytes"], rows))
    out.append("")

    header = ["Message", "PR 1371"] + names
    rows = []
    rows.append(["`channel_announcement_2`",
                 fmt(channel_announcement_pr1371())] +
                [fmt(channel_announcement(s, *f))
                 for s, f in zip(sigs, FUNDING_PROOF)])
    rows.append(["`announcement_signatures_2`",
                 fmt(announcement_signatures_pr1371())] +
                [fmt(announcement_signatures(s, *f))
                 for s, f in zip(sigs, FUNDING_PROOF)])
    rows.append(["`channel_update_2`", fmt(channel_update_pr1371())] +
                [fmt(channel_update(s)) for s in sigs])
    for label, keys in KEM_CASES:
        rows.append([f"`node_announcement_2`, {label}",
                     fmt(node_announcement_pr1371())] +
                    [fmt(node_announcement(s, keys)) for s in sigs])
    out.append("Message sizes in bytes, including the 2-byte type. The "
               "PR 1371 column is the same message today, with BIP 340 "
               "signatures, secp256k1 keys and no KEM keys.")
    out.append("")
    out.append(table(header, rows))
    out.append("")

    largest = max(channel_announcement(s, *f)
                  for s, f in zip(sigs, FUNDING_PROOF))
    for _, keys in KEM_CASES:
        largest = max(largest, max(node_announcement(s, keys) for s in sigs))
    assert largest <= MAX_MESSAGE
    out.append(f"The largest message above is {fmt(largest)} bytes, against "
               f"a limit of {fmt(MAX_MESSAGE)}.")
    out.append("")

    out.append("Funding-proof options. The node signatures are "
               "scheme 0x01 in the first two rows, the stateful hybrid in "
               "rows three to six, and bare stateful SHRINCS in the last. "
               "\"Proof\" is the bytes of the funding-proof records in "
               "`channel_announcement_2`. \"Per node\" is the "
               "`announcement_signatures_2` each node sends.")
    out.append("")
    rows = []
    for label, node_sig, p521, shrincs in OPTIONS:
        rows.append([label,
                     fmt(records_size(funding_records(p521, shrincs))),
                     fmt(channel_announcement(node_sig, p521, shrincs)),
                     fmt(announcement_signatures(node_sig, p521, shrincs))])
    out.append(table(["Funding proof", "Proof",
                      "`channel_announcement_2`",
                      "Per node"], rows))
    out.append("")

    out.append("Per channel: one `channel_announcement_2` and two "
               "`channel_update_2`, without batching. The last column "
               f"scales to {fmt(GRAPH_CHANNELS)} channels.")
    out.append("")
    rows = []
    base = (channel_announcement_pr1371() + 2 * channel_update_pr1371())
    rows.append(["PR 1371", fmt(base),
                 f"{base * GRAPH_CHANNELS / 1e6:,.0f} MB"])
    for (n, s), f in zip(SCHEMES, FUNDING_PROOF):
        per = channel_announcement(s, *f) + 2 * channel_update(s)
        rows.append([n, fmt(per), f"{per * GRAPH_CHANNELS / 1e6:,.0f} MB"])
    out.append(table(["Scheme", "Bytes per channel",
                      f"{fmt(GRAPH_CHANNELS)} channels"], rows))
    out.append("")

    out.append("`channel_update_2` batching: bytes per update for a node "
               "with n channels, counting the update and its share of one "
               "`channel_update_batch`. \"Own\" is the unbatched update.")
    out.append("")
    ns = (1, 10, 100, 1000)
    header = ["Scheme", "Own"] + [f"n = {fmt(n)}" for n in ns]
    rows = []
    for name, s in SCHEMES:
        row = [name, fmt(channel_update(s))]
        for n in ns:
            per = channel_update_batched(n) + channel_update_batch(s) / n
            row.append(fmt(round(per)))
        rows.append(row)
    out.append(table(header, rows))
    out.append("")

    out.append("Batch proof size by n: a 2-byte index and "
               "ceil(log2 n) path hashes.")
    out.append("")
    rows = []
    for n in ns:
        rows.append([fmt(n), str(batch_depth(n)),
                     fmt(2 + MERKLE_HASH * batch_depth(n))])
    out.append(table(["n", "Path hashes", "Proof bytes"], rows))
    out.append("")

    out.append(f"Stateful budget of a depth-{NODE_KEY_DEPTH} node key "
               f"({fmt(2 ** NODE_KEY_DEPTH)} signatures) if each channel's "
               "update is refreshed once a day (an illustrative rate), in "
               "days.")
    out.append("")
    rows = []
    for n in (10, 100, 1000):
        rows.append([fmt(n), fmt(2 ** NODE_KEY_DEPTH // n),
                     fmt(2 ** NODE_KEY_DEPTH)])
    out.append(table(["Channels", "Unbatched", "Batched"], rows))
    return "\n".join(out)


BEGIN = "<!-- sizes:begin -->"
END = "<!-- sizes:end -->"


def check(path):
    """Fails if the tables between the markers in path are not current."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    try:
        inner = text.split(BEGIN, 1)[1].split(END, 1)[0]
    except IndexError:
        print(f"{path}: size markers not found")
        return 1
    if inner.strip() != report().strip():
        print(f"{path}: size tables are stale; run make sizes and paste "
              "the output between the markers")
        return 1
    print("sizes-check: ok")
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        sys.exit(check(sys.argv[2]))
    print(report())
