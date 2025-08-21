require 'json'
require 'minitest'
require 'melos'
include Minitest::Assertions
include Melos::Util

class << self
attr_accessor :assertions
end
self.assertions = 0

# Use the first vector entries to exercise the new Group message-building API
mpv = JSON.parse(File.read('test_vectors/message-protection.json')).first
thv = JSON.parse(File.read('test_vectors/transcript-hashes.json')).first

suite = Melos::Crypto::CipherSuite.new(mpv['cipher_suite'])
group_id = from_hex(mpv['group_id'])
epoch = mpv['epoch']

group_context = Melos::Struct::GroupContext.create(
  cipher_suite: mpv['cipher_suite'],
  group_id: group_id,
  epoch: epoch,
  tree_hash: from_hex(mpv['tree_hash']),
  confirmed_transcript_hash: from_hex(mpv['confirmed_transcript_hash']),
  extensions: []
)

encryption_secret = from_hex(mpv['encryption_secret'])
sender_data_secret = from_hex(mpv['sender_data_secret'])
membership_key = from_hex(mpv['membership_key'])
confirmation_key = from_hex(thv['confirmation_key'])
signature_pub = from_hex(mpv['signature_pub'])
signature_priv = from_hex(mpv['signature_priv'])

group = Melos::Group.new(
  suite: suite,
  group_context: group_context,
  membership_key: membership_key,
  confirmation_key: confirmation_key,
  sender_data_secret: sender_data_secret,
  encryption_secret: encryption_secret
)
# Set interim transcript hash from vectors for commit confirmation computation
group.instance_variable_set(:@interim_transcript_hash, from_hex(thv['interim_transcript_hash_before']))

# Proposal (public)
proposal = Melos::Struct::Proposal.new(from_hex(mpv['proposal']))
public_proposal = group.build_public_proposal(
  proposal: proposal,
  sender_leaf_index: 1,
  signer_private_key: signature_priv,
  authenticated_data: 'authenticated_data'
)
ac = public_proposal.unprotect(suite, membership_key, group_context)
raise 'public proposal verify failed' unless ac.verify(suite, signature_pub, group_context)
raise 'public proposal content mismatch' unless ac.content.proposal.raw == proposal.raw
puts '[s] Group.build_public_proposal -> verifies and matches content'

# Proposal (private)
private_proposal = group.build_private_proposal(
  proposal: proposal,
  sender_leaf_index: 1,
  signer_private_key: signature_priv,
  authenticated_data: 'authenticated_data',
  padding_size: 7
)
st = Melos::SecretTree.create(suite, 2, encryption_secret)
ac2 = private_proposal.unprotect(suite, st, sender_data_secret)
raise 'private proposal verify failed' unless ac2.verify(suite, signature_pub, group_context)
raise 'private proposal content mismatch' unless ac2.content.proposal.raw == proposal.raw
puts '[s] Group.build_private_proposal -> unprotects and verifies'

# Commit (public)
commit = Melos::Struct::Commit.new(from_hex(mpv['commit']))
public_commit = group.build_commit(
  commit: commit,
  sender_leaf_index: 1,
  signer_private_key: signature_priv,
  as_private: false,
  authenticated_data: 'authenticated_data'
)
ac3 = public_commit.unprotect(suite, membership_key, group_context)
raise 'public commit verify failed' unless ac3.verify(suite, signature_pub, group_context)
raise 'public commit content mismatch' unless ac3.content.commit.raw == commit.raw
puts '[s] Group.build_commit (public) -> verifies and matches content'

# Commit (private)
private_commit = group.build_commit(
  commit: commit,
  sender_leaf_index: 1,
  signer_private_key: signature_priv,
  as_private: true,
  authenticated_data: 'authenticated_data',
  padding_size: 9
)
st2 = Melos::SecretTree.create(suite, 2, encryption_secret)
ac4 = private_commit.unprotect(suite, st2, sender_data_secret)
raise 'private commit verify failed' unless ac4.verify(suite, signature_pub, group_context)
raise 'private commit content mismatch' unless ac4.content.commit.raw == commit.raw
puts '[s] Group.build_commit (private) -> unprotects and verifies'

# Application (private only)
application = from_hex(mpv['application'])
private_app = group.build_application(
  data: application,
  sender_leaf_index: 1,
  signer_private_key: signature_priv,
  authenticated_data: 'authenticated_data',
  padding_size: 5
)
st3 = Melos::SecretTree.create(suite, 2, encryption_secret)
ac5 = private_app.unprotect(suite, st3, sender_data_secret)
raise 'private application verify failed' unless ac5.verify(suite, signature_pub, group_context)
raise 'private application content mismatch' unless ac5.content.application_data == application
puts '[s] Group.build_application (private) -> unprotects and verifies'


