module Melos
  class Group
    attr_reader :suite, :group_context, :interim_transcript_hash,
                :membership_key, :confirmation_key, :sender_data_secret,
                :secret_tree

    def initialize(suite:, group_context:, membership_key:, confirmation_key:, sender_data_secret:, encryption_secret:)
      @suite = suite
      @group_context = group_context
      @membership_key = membership_key
      @confirmation_key = confirmation_key
      @sender_data_secret = sender_data_secret
      @interim_transcript_hash = "" # caller should pass current ith if needed; default empty per RFC examples
      # Minimal secret tree for sending; caller should pass a prepared SecretTree as needed
      @secret_tree = Melos::SecretTree.create(suite, 2, encryption_secret) # default 2 leaves for examples; for real usage, construct according to group size
    end

    # Build a public Proposal message (member sender)
    def build_public_proposal(proposal:, sender_leaf_index:, signer_private_key:, authenticated_data: "")
      fc = Melos::Struct::FramedContent.create(
        group_id: group_context.group_id,
        epoch: group_context.epoch,
        sender: Melos::Struct::Sender.create_member(sender_leaf_index),
        authenticated_data: authenticated_data,
        content_type: Melos::Constants::ContentType::PROPOSAL,
        content: proposal
      )
      ac = Melos::Messages.build_authenticated_content(
        suite: suite,
        group_context: group_context,
        wire_format: Melos::Constants::WireFormat::MLS_PUBLIC_MESSAGE,
        framed_content: fc,
        signer_private_key: signer_private_key
      )
      Melos::Messages.to_public_message(ac, suite: suite, membership_key: membership_key, group_context: group_context)
    end

    # Build a private Proposal message (member sender)
    def build_private_proposal(proposal:, sender_leaf_index:, signer_private_key:, authenticated_data: "", padding_size: 0)
      fc = Melos::Struct::FramedContent.create(
        group_id: group_context.group_id,
        epoch: group_context.epoch,
        sender: Melos::Struct::Sender.create_member(sender_leaf_index),
        authenticated_data: authenticated_data,
        content_type: Melos::Constants::ContentType::PROPOSAL,
        content: proposal
      )
      ac = Melos::Messages.build_authenticated_content(
        suite: suite,
        group_context: group_context,
        wire_format: Melos::Constants::WireFormat::MLS_PRIVATE_MESSAGE,
        framed_content: fc,
        signer_private_key: signer_private_key
      )
      Melos::Messages.to_private_message(ac, suite: suite, secret_tree: secret_tree, sender_data_secret: sender_data_secret, padding_size: padding_size)
    end

    # Build a commit message (public or private). Caller supplies a pre-built Commit struct.
    # This helper computes confirmation_tag from current interim_transcript_hash and places it in FCAD.
    def build_commit(commit:, sender_leaf_index:, signer_private_key:, as_private: true, authenticated_data: "", padding_size: 0)
      fc = Melos::Struct::FramedContent.create(
        group_id: group_context.group_id,
        epoch: group_context.epoch,
        sender: Melos::Struct::Sender.create_member(sender_leaf_index),
        authenticated_data: authenticated_data,
        content_type: Melos::Constants::ContentType::COMMIT,
        content: commit
      )
      wire = as_private ? Melos::Constants::WireFormat::MLS_PRIVATE_MESSAGE : Melos::Constants::WireFormat::MLS_PUBLIC_MESSAGE
      ac = Melos::Messages.build_authenticated_content(
        suite: suite,
        group_context: group_context,
        wire_format: wire,
        framed_content: fc,
        signer_private_key: signer_private_key
      )
      confirmation_tag, confirmed_th = Melos::Messages.compute_confirmation_tag_for_commit(
        suite: suite,
        confirmation_key: confirmation_key,
        interim_transcript_hash: interim_transcript_hash,
        authenticated_commit: ac
      )
      ac.auth.instance_variable_set(:@confirmation_tag, confirmation_tag)
      if as_private
        Melos::Messages.to_private_message(ac, suite: suite, secret_tree: secret_tree, sender_data_secret: sender_data_secret, padding_size: padding_size)
      else
        Melos::Messages.to_public_message(ac, suite: suite, membership_key: membership_key, group_context: group_context)
      end
    end

    # Build a private application message
    def build_application(data:, sender_leaf_index:, signer_private_key:, authenticated_data: "", padding_size: 0)
      fc = Melos::Struct::FramedContent.create(
        group_id: group_context.group_id,
        epoch: group_context.epoch,
        sender: Melos::Struct::Sender.create_member(sender_leaf_index),
        authenticated_data: authenticated_data,
        content_type: Melos::Constants::ContentType::APPLICATION,
        content: data
      )
      ac = Melos::Messages.build_authenticated_content(
        suite: suite,
        group_context: group_context,
        wire_format: Melos::Constants::WireFormat::MLS_PRIVATE_MESSAGE,
        framed_content: fc,
        signer_private_key: signer_private_key
      )
      Melos::Messages.to_private_message(ac, suite: suite, secret_tree: secret_tree, sender_data_secret: sender_data_secret, padding_size: padding_size)
    end
  end
end


