import GossipModel.Messages

/-
The spec's size tables, computed by encoding concrete messages with the
model's encoders and measuring the bytes.

Each message below has the illustrative contents `cmd/gossipsize` uses:
a channel of 10,000,000 satoshis with no features, an update that sets
`cltv_expiry_delta` to 144, `htlc_maximum_msat` to 9,900,000,000 and
`fee_proportional_millionths` to 500, and a node announcement with 6 bytes
of features, a color, a 16-byte alias, one IPv4 address and its KEM keys.
Keys and signatures are zero bytes of the assumed lengths, which changes
no length. The `#guard` lines compare the results with the numbers
earlier Python script `scripts/sizes.py` printed on 2026-12-08, copied from
its output. `cmd/gossipsize` replaced that script on 2026-12-09 and printed
byte-identical output to it on one run, so the numbers are the ones the tool
prints. The build fails if the model and those numbers disagree. Each concrete
message is also decoded again, so the decoder runs on every message the
tables measure.

The PR 1371 column has no message of this model behind it. It is computed
with the same TLV encoder from PR 1371's value lengths. `cmd/gossipsize` measures that column from
lnd's own `lnwire` types instead.
-/

namespace Gossip.Sizes

/-- `n` zero bytes. -/
def zeros (n : Nat) : Bytes := List.replicate n 0

/-- A fixed-length value of zero bytes. -/
def vz (n : Nat) : Vec n := ⟨zeros n, by simp [zeros]⟩

/-! ## Inputs, as `cmd/gossipsize` states them -/

/-- A stateful SHRINCS signature from a leaf at depth `d` of a balanced
tree: the formula `cmd/gossipsize` takes from `shrincs_sign` at the
SHRINCS commit the spec cites. -/
def shrincsStateful (d : Nat) : Nat :=
  1 + 16 + (min d 64 + 7) / 8 + 2 + 512 + 16 * d

-- The size tool asserts that depths 1 and 255 give SHRINCS_SF_SIGNATURE_SIZE_MIN
-- and SHRINCS_SF_SIGNATURE_SIZE_MAX.
#guard shrincsStateful 1 = 548
#guard shrincsStateful 255 = 4619

/-- The stateful signature of a depth-16 key, for node and funding keys. -/
def sfLen : Nat := shrincsStateful 16
/-- `SHRINCS_SL_SIGNATURE_SIZE`. -/
def slLen : Nat := 5777

/-- The five signature columns of the spec's tables. -/
inductive Mode
  | p521 | sf | sl | hsf | hsl
  deriving Repr, DecidableEq

def modes : List Mode := [.p521, .sf, .sl, .hsf, .hsl]

/-- The signature field each column uses. -/
def sigOf : Mode → SigField
  | .p521 => .p521 (vz 133)
  | .sf => .shrincs (zeros sfLen)
  | .sl => .shrincs (zeros slLen)
  | .hsf => .hybrid (vz 133) (zeros sfLen) (by simp only [zeros, List.length_replicate]; decide)
  | .hsl => .hybrid (vz 133) (zeros slLen) (by simp only [zeros, List.length_replicate]; decide)

/-- The P-521 part of a funding proof: aggregate, separate, or none. -/
inductive P521Part | agg | sep | none

/-- The SHRINCS part: stateful, stateless, or none. -/
inductive ShrincsPart | sf | sl | none

/-- The funding proof that goes with each column (`FUNDING_PROOF`). -/
def fundingOf : Mode → P521Part × ShrincsPart
  | .p521 => (.agg, .none)
  | .sf => (.none, .sf)
  | .sl => (.none, .sl)
  | .hsf => (.agg, .sf)
  | .hsl => (.agg, .sl)

def p521Of : P521Part → Option FundingP521
  | .agg => some (.agg (vz 133))
  | .sep => some (.sep (vz 133) (vz 133))
  | .none => none

def shrincsOf : ShrincsPart → Option (Bytes × Bytes)
  | .sf => some (zeros sfLen, zeros sfLen)
  | .sl => some (zeros slLen, zeros slLen)
  | .none => none

def contributionOf : P521Part → Option P521Contribution
  | .agg => some (.partialSig (vz 66))
  | .sep => some (.full (vz 133))
  | .none => none

def shrincsContributionOf : ShrincsPart → Option Bytes
  | .sf => some (zeros sfLen)
  | .sl => some (zeros slLen)
  | .none => none

def identity : IdentityRecord := IdentityRecord.ofKeys (vz 67) (vz 48)

/-! ## The messages -/

def channelAnnouncement (sig : SigField) (p : P521Part) (s : ShrincsPart) :
    ChannelAnnouncement2 where
  chainHash := none
  features := none
  scid := vz 8
  capacitySatoshis := ⟨10000000, by decide⟩
  identity1 := identity
  identity2 := identity
  fundingKeys1 := (vz 67, vz 48)
  fundingKeys2 := (vz 67, vz 48)
  outpoint := (vz 32, ⟨0, by decide⟩)
  nodeSignature1 := sig
  nodeSignature2 := sig
  p521Funding := p521Of p
  shrincsFunding := shrincsOf s

def announcementSignatures (sig : SigField) (p : P521Part) (s : ShrincsPart) :
    AnnouncementSignatures2 where
  channelId := vz 32
  scid := vz 8
  nodeSignature := sig
  fundingTxid := vz 32
  p521Funding := contributionOf p
  shrincsFunding := shrincsContributionOf s

def channelUpdate (auth : Auth) : ChannelUpdate2 where
  chainHash := none
  scidDir := vz 9
  blockHeight := ⟨0, by decide⟩
  disableFlags := none
  cltvExpiryDelta := some ⟨144, by decide⟩
  htlcMinimumMsat := none
  htlcMaximumMsat := ⟨9900000000, by decide⟩
  feeBaseMsat := none
  feeProportionalMillionths := some ⟨500, by decide⟩
  inboundFeeBaseMsat := none
  inboundFeeProportionalMillionths := none
  auth := auth

def updateBatch (sig : SigField) : ChannelUpdateBatch where
  chainHash := none
  nodeId := vz 32
  blockHeight := ⟨0, by decide⟩
  updateRoot := vz 32
  updateCount := ⟨0, by decide⟩
  signature := sig

/-- One `kem_key` entry of a key of `len` bytes. -/
def kemEntry (suite usage len : Nat) (hs : suite < 256 ^ 2 := by decide)
    (hu : usage < 256 ^ 1 := by decide) (hl : len < 65536 := by decide) : KemKey :=
  (⟨suite, hs⟩, ⟨usage, hu⟩, ⟨zeros len, by simp [zeros]; exact hl⟩)

/-- The three KEM cases of the size tool. Suite numbers are placeholders,
since none is assigned; they do not change a length. One key serves both
uses (usage bits 0 and 1); two keys of one suite take one bit each. -/
def kemOneMlkem : { ks : List KemKey // kemOk ks = true } :=
  ⟨[kemEntry 1 3 1184], by decide⟩
def kemTwoMlkem : { ks : List KemKey // kemOk ks = true } :=
  ⟨[kemEntry 1 1 1184, kemEntry 1 2 1184], by decide⟩
def kemOneHybrid : { ks : List KemKey // kemOk ks = true } :=
  ⟨[kemEntry 2 3 1251], by decide⟩

def nodeAnnouncement (sig : SigField) (kem : { ks : List KemKey // kemOk ks = true }) :
    NodeAnnouncement2 where
  features := zeros 6
  color := some (vz 3)
  blockHeight := ⟨0, by decide⟩
  alias := some ⟨zeros 16, by decide⟩
  identity := identity
  ipv4 := some [vz 6]
  kemKeys := kem
  ipv6 := none
  torV3 := none
  dns := none
  signature := sig

/-! ## Lengths, and a decode of each measured message -/

def len {M} (mc : MsgCodec M) (m : M) : Nat := (mc.encode m).length
def decodes {M} (mc : MsgCodec M) (m : M) : Bool := (mc.decode (mc.encode m)).isSome

def caLen (m : Mode) : Nat :=
  len ChannelAnnouncement2.codec
    (channelAnnouncement (sigOf m) (fundingOf m).1 (fundingOf m).2)
def asLen (m : Mode) : Nat :=
  len AnnouncementSignatures2.codec
    (announcementSignatures (sigOf m) (fundingOf m).1 (fundingOf m).2)
def cuLen (m : Mode) : Nat := len ChannelUpdate2.codec (channelUpdate (.sig (sigOf m)))
def naLen (kem : { ks : List KemKey // kemOk ks = true }) (m : Mode) : Nat :=
  len NodeAnnouncement2.codec (nodeAnnouncement (sigOf m) kem)

/-- The PR 1371 column: PR 1371's records, with a 33-byte secp256k1 point,
a 64-byte BIP 340 signature and two 32-byte MuSig2 partial signatures,
through the same encoder. -/
def pr1371 (vals : List (Nat × Nat)) : Nat :=
  2 + (encStream (vals.map (fun (t, n) => (t, zeros n)))).length

def capLen : Nat := ((Codec.tu 8).enc ⟨10000000, by decide⟩).length
def htlcMaxLen : Nat := ((Codec.tu 8).enc ⟨9900000000, by decide⟩).length
def feeLen : Nat := ((Codec.tu 4).enc ⟨500, by decide⟩).length

def pr1371Announcement : Nat :=
  pr1371 [(4, 8), (6, capLen), (8, 33), (10, 33), (12, 33), (14, 33), (18, 34), (240, 64)]
def pr1371Signatures : Nat := pr1371 [(0, 32), (2, 8), (4, 64), (6, 32)]
def pr1371Update : Nat :=
  pr1371 [(2, 9), (4, 4), (10, 2), (14, htlcMaxLen), (18, feeLen), (240, 64)]
def pr1371Node : Nat :=
  pr1371 [(0, 6), (1, 3), (2, 4), (3, 16), (4, 33), (5, 6), (240, 64)]

/-! ## The tables -/

/-- Signature field, the value of one signature TLV. -/
def sigFieldTable : List Nat := modes.map (fun m => (sigField.enc (sigOf m)).length)
#guard sigFieldTable = [134, 790, 5778, 923, 5911]

/-- Stateful SHRINCS signature by depth: signatures and bytes. -/
def depthTable : List (List Nat) := [8, 12, 16, 20].map (fun d => [2 ^ d, shrincsStateful d])
#guard depthTable = [[256, 660], [4096, 725], [65536, 789], [1048576, 854]]

/-- Message sizes: PR 1371, then the five columns. -/
def messageTable : List (List Nat) :=
  [ pr1371Announcement :: modes.map caLen,
    pr1371Signatures :: modes.map asLen,
    pr1371Update :: modes.map cuLen,
    pr1371Node :: modes.map (naLen kemOneMlkem),
    pr1371Node :: modes.map (naLen kemTwoMlkem),
    pr1371Node :: modes.map (naLen kemOneHybrid) ]
#guard messageTable =
  [[259, 937, 3705, 23657, 4107, 24059], [146, 285, 1668, 11644, 1870, 11846],
   [100, 170, 828, 5816, 961, 5949], [148, 1497, 2155, 7143, 2288, 7276],
   [148, 2686, 3344, 8332, 3477, 8465], [148, 1564, 2222, 7210, 2355, 7343]]

/-- The largest message of the table, as the size tool computes it: over the
announcement and node announcement rows. -/
def largest : Nat :=
  ((modes.map caLen) ++ (modes.map (naLen kemOneMlkem)) ++ (modes.map (naLen kemTwoMlkem)) ++
    (modes.map (naLen kemOneHybrid))).foldl max 0
#guard largest = 24059
#guard largest ≤ maxMessage

-- Every message the table measures decodes back.
#guard modes.all (fun m =>
  decodes ChannelAnnouncement2.codec
    (channelAnnouncement (sigOf m) (fundingOf m).1 (fundingOf m).2) &&
  decodes AnnouncementSignatures2.codec
    (announcementSignatures (sigOf m) (fundingOf m).1 (fundingOf m).2) &&
  decodes ChannelUpdate2.codec (channelUpdate (.sig (sigOf m))) &&
  decodes NodeAnnouncement2.codec (nodeAnnouncement (sigOf m) kemOneMlkem) &&
  decodes NodeAnnouncement2.codec (nodeAnnouncement (sigOf m) kemTwoMlkem) &&
  decodes NodeAnnouncement2.codec (nodeAnnouncement (sigOf m) kemOneHybrid) &&
  decodes ChannelUpdateBatch.codec (updateBatch (sigOf m)))

/-- The funding-proof options (`OPTIONS`): the node signature mode and the
two parts of the proof. -/
def options : List (Mode × P521Part × ShrincsPart) :=
  [(.p521, .agg, .none), (.p521, .sep, .none), (.hsf, .agg, .sf), (.hsf, .agg, .sl),
   (.hsf, .agg, .none), (.hsf, .sep, .sl), (.sf, .none, .sl)]

/-- The bytes of the funding-proof records: types 244, 246 and 248. -/
def proofLen (p : P521Part) (s : ShrincsPart) : Nat :=
  optLen 244 fundingP521 (p521Of p) +
  optLen 246 shrincsFundingCodec ((shrincsOf s).map Prod.fst) +
  optLen 248 shrincsFundingCodec ((shrincsOf s).map Prod.snd)

def optionsTable : List (List Nat) :=
  options.map (fun (m, p, s) =>
    [proofLen p s,
     len ChannelAnnouncement2.codec (channelAnnouncement (sigOf m) p s),
     len AnnouncementSignatures2.codec (announcementSignatures (sigOf m) p s)])
#guard optionsTable =
  [[136, 937, 285], [271, 1072, 352], [1724, 4107, 1870], [11700, 14083, 6858],
   [136, 2519, 1076], [11835, 14218, 6925], [11564, 13681, 6656]]

/-- Rounds `a / b` to the nearest integer, a half to the even neighbour,
as Python's `round` and `format` do, which the earlier script used. It rounded floats; for these
quotients, whose fractional parts are multiples of 1/1000 at worst, the
float result rounds the same way. -/
def roundDiv (a b : Nat) : Nat :=
  let q := a / b
  let r := a % b
  if 2 * r > b then q + 1 else if 2 * r < b then q else if q % 2 = 0 then q else q + 1

/-- Per channel: one announcement and two updates, and the same scaled to
50,000 channels in MB (bytes / 20 at 50,000 channels and 10^6 bytes). -/
def perChannel : List Nat :=
  (pr1371Announcement + 2 * pr1371Update) :: modes.map (fun m => caLen m + 2 * cuLen m)
def perChannelTable : List (List Nat) := perChannel.map (fun b => [b, roundDiv b 20])
#guard perChannelTable =
  [[459, 23], [1277, 64], [5361, 268], [35289, 1764], [6029, 301], [35957, 1798]]

/-- `ceil(log2 n)`, the depth of a batch of `n` updates. -/
def batchDepth (n : Nat) : Nat := if n ≤ 1 then 0 else Nat.log2 (n - 1) + 1

/-- A `channel_update_2` carrying a proof into a batch of `n`. -/
def batchedUpdate (n : Nat) : ChannelUpdate2 :=
  channelUpdate (.batch (⟨0, by decide⟩, List.replicate (batchDepth n) (vz 32)))

def ns : List Nat := [1, 10, 100, 1000]

/-- Bytes per update for a node with `n` channels: the batched update and
its share of one batch. -/
def batchingTable : List (List Nat) :=
  modes.map (fun m =>
    cuLen m :: ns.map (fun n =>
      roundDiv (len ChannelUpdate2.codec (batchedUpdate n) * n +
        len ChannelUpdateBatch.codec (updateBatch (sigOf m))) n))
#guard batchingTable =
  [[170, 254, 188, 264, 360], [828, 912, 253, 271, 361], [5816, 5900, 752, 321, 366],
   [961, 1045, 267, 272, 361], [5949, 6033, 766, 322, 366]]
-- One entry is an exact half: the stateless hybrid at n = 10 is 765.5,
-- which the earlier Python script rounded to 766.
#guard roundDiv (len ChannelUpdate2.codec (batchedUpdate 10) * 10 +
  len ChannelUpdateBatch.codec (updateBatch (sigOf .hsl))) 10 = 766
#guard 2 * ((len ChannelUpdate2.codec (batchedUpdate 10) * 10 +
  len ChannelUpdateBatch.codec (updateBatch (sigOf .hsl))) % 10) = 10
#guard ns.all (fun n => decodes ChannelUpdate2.codec (batchedUpdate n))

/-- Batch proof size by `n`: path hashes, and the bytes of the proof. -/
def proofTable : List (List Nat) :=
  ns.map (fun n =>
    [batchDepth n,
     (batchProof.enc (⟨0, by decide⟩, List.replicate (batchDepth n) (vz 32))).length])
#guard proofTable = [[0, 2], [4, 130], [7, 226], [10, 322]]

/-- Days a depth-16 key lasts at one update per channel per day. -/
def budgetTable : List (List Nat) :=
  [10, 100, 1000].map (fun n => [2 ^ 16 / n, 2 ^ 16])
#guard budgetTable = [[6553, 65536], [655, 65536], [65, 65536]]

end Gossip.Sizes
