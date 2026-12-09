import GossipModel

-- The axioms the headline theorems rest on. `make lean` prints them.
#print axioms Gossip.decStream_encStream
#print axioms Gossip.decStream_some
#print axioms Gossip.channelAnnouncement2_roundtrip
#print axioms Gossip.channelAnnouncement2_canonical
#print axioms Gossip.channelAnnouncement2_injective
#print axioms Gossip.channelAnnouncement2_length
#print axioms Gossip.announcementSignatures2_roundtrip
#print axioms Gossip.announcementSignatures2_canonical
#print axioms Gossip.announcementSignatures2_injective
#print axioms Gossip.announcementSignatures2_length
#print axioms Gossip.channelUpdate2_roundtrip
#print axioms Gossip.channelUpdate2_canonical
#print axioms Gossip.channelUpdate2_injective
#print axioms Gossip.channelUpdate2_length
#print axioms Gossip.nodeAnnouncement2_roundtrip
#print axioms Gossip.nodeAnnouncement2_canonical
#print axioms Gossip.nodeAnnouncement2_injective
#print axioms Gossip.nodeAnnouncement2_length
#print axioms Gossip.channelUpdateBatch_roundtrip
#print axioms Gossip.channelUpdateBatch_canonical
#print axioms Gossip.channelUpdateBatch_injective
#print axioms Gossip.channelUpdateBatch_length
#print axioms Gossip.identityRecord_ofKeys_length
#print axioms Gossip.channelAnnouncement_cost_one
#print axioms Gossip.channelAnnouncement_cost_twoBefore
#print axioms Gossip.channelAnnouncement_cost_twoAfter
#print axioms Gossip.announcementSignatures_cost
#print axioms Gossip.oneField_cost
