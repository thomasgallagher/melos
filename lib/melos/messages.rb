module Melos
  module Messages
    module_function

    # Build AuthenticatedContent for proposal/commit/application and sign it.
    # For commit, you can optionally pass confirmation_tag to place in FCAD.
    def build_authenticated_content(suite:, group_context:, wire_format:, framed_content:, signer_private_key:, confirmation_tag: nil)
      ac = Melos::Struct::AuthenticatedContent.create(
        wire_format: wire_format,
        content: framed_content,
        auth: nil
      )
      ac.sign(suite, signer_private_key, group_context)
      if framed_content.content_type == Melos::Constants::ContentType::COMMIT && !confirmation_tag.nil?
        ac.auth.instance_variable_set(:@confirmation_tag, confirmation_tag)
      end
      ac
    end

    # Compute confirmation_tag for a signed commit authenticated content per RFC 8.2
    # Inputs: current interim_transcript_hash and confirmation_key for the epoch
    def compute_confirmation_tag_for_commit(suite:, confirmation_key:, interim_transcript_hash:, authenticated_commit:)
      raise ArgumentError, "content_type must be COMMIT" unless authenticated_commit.content.content_type == Melos::Constants::ContentType::COMMIT
      cth_input = authenticated_commit.confirmed_transcript_hash_input.raw
      confirmed_transcript_hash = Melos::Crypto.hash(suite, interim_transcript_hash + cth_input)
      confirmation_tag = Melos::Crypto.mac(suite, confirmation_key, confirmed_transcript_hash)
      [confirmation_tag, confirmed_transcript_hash]
    end

    # Wrap to PublicMessage and compute membership tag
    def to_public_message(authenticated_content, suite:, membership_key:, group_context:)
      Melos::Struct::PublicMessage.protect(authenticated_content, suite, membership_key, group_context)
    end

    # Wrap to PrivateMessage and seal with secret tree
    def to_private_message(authenticated_content, suite:, secret_tree:, sender_data_secret:, padding_size: 0)
      Melos::Struct::PrivateMessage.protect(authenticated_content, suite, secret_tree, sender_data_secret, padding_size)
    end
  end
end


