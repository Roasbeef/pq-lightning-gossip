import GossipModel

-- The axioms the headline theorems rest on. `make lean` prints them.
#print axioms Gossip.MsgCodec.decode_encode
#print axioms Gossip.MsgCodec.decode_some
#print axioms Gossip.MsgCodec.encode_inj
#print axioms Gossip.ChannelAnnouncement2.codec
#print axioms Gossip.AnnouncementSignatures2.codec
#print axioms Gossip.ChannelUpdate2.codec
#print axioms Gossip.NodeAnnouncement2.codec
#print axioms Gossip.ChannelUpdateBatch.codec
