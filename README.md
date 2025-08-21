# Melos


[![Gem Version](https://badge.fury.io/rb/melos.svg)](https://badge.fury.io/rb/melos)

a [Messaging Layer Security Protocol](https://www.rfc-editor.org/rfc/rfc9420.html) implementation in Ruby

(yes, [an mls gem](https://rubygems.org/gems/mls) happened to exist since 2014, so...)

## Note on implementation status

As of version 0.0.1, this implements:

- Serialization/deserialization of messages
- Key Schedule
- Encryption Secret Tree
- Applying Add/Update/Remove/PreSharedKey/GroupContextExtensions Proposal types
- (thus passes all test vectors in [mls-implementations/test-vectors.md](https://github.com/mlswg/mls-implementations/blob/main/test-vectors.md))

### Message creation (new)

You can now create and sign MLS messages using a minimal `Melos::Group` helper.

```ruby
require 'melos'

suite = Melos::Crypto::CipherSuite.new(1)
group_context = Melos::Struct::GroupContext.create(
  cipher_suite: 1,
  group_id: "group".b,
  epoch: 0,
  tree_hash: "".b,
  confirmed_transcript_hash: "".b,
  extensions: []
)

group = Melos::Group.new(
  suite: suite,
  group_context: group_context,
  membership_key: "\x00" * suite.kdf.n_h,
  confirmation_key: "\x00" * suite.kdf.n_h,
  sender_data_secret: "\x00" * suite.kdf.n_h,
  encryption_secret: "\x00" * suite.kdf.n_h
)

# Build proposal messages
proposal = Melos::Struct::Proposal.new(...)
pub_prop = group.build_public_proposal(proposal: proposal, sender_leaf_index: 1, signer_private_key: priv)
priv_prop = group.build_private_proposal(proposal: proposal, sender_leaf_index: 1, signer_private_key: priv)

# Build commit messages (computes confirmation_tag per RFC 9420 §8.2)
commit = Melos::Struct::Commit.new(...)
pub_commit = group.build_commit(commit: commit, sender_leaf_index: 1, signer_private_key: priv, as_private: false)
priv_commit = group.build_commit(commit: commit, sender_leaf_index: 1, signer_private_key: priv, as_private: true)

# Build application message (private)
app_msg = group.build_application(data: "hello".b, sender_leaf_index: 1, signer_private_key: priv)
```

but lacks the following (not a complete list):
- Applying ReInit/ExternalInit proposals
- Validation (rejecting error cases)
