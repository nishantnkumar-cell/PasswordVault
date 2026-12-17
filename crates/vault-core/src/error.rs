use core::fmt;

/// Errors from parsing, unlocking or editing a vault.
///
/// Variants deliberately carry no data, so no secret can leak through an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The bytes are not a well-formed vault file (section 2 and 3).
    Malformed,
    /// The file uses a format version or algorithm this reader does not support.
    Unsupported,
    /// The header is not in canonical encoding.
    NonCanonical,
    /// Argon2id parameters are outside the bounds in section 3.1.
    KdfOutOfBounds,
    /// Argon2id could not get the memory it needs (for example a memory
    /// lock limit is too low for this vault's cost).
    KdfOutOfMemory,
    /// The key-commitment tag did not match: wrong password or hardware factor.
    WrongFactor,
    /// The commitment matched but authenticated decryption failed.
    CorruptSlot,
    /// The header MAC did not verify after unlock (section 4.5).
    HeaderTampered,
    /// The body did not decrypt or decode.
    CorruptBody,
    /// An item did not decrypt.
    CorruptItem,
    /// A sealed item's envelope opened, but it is bound to another item, or
    /// to a kind or URL set the item no longer has: it was moved, or the
    /// item changed around it (item-reauth.md 5.2).
    ItemAltered,
    /// The slot's factor kind is reserved for a later format version, or the
    /// credential does not fit the slot.
    FactorMismatch,
    /// No slot or item with that ID.
    NotFound,
    /// The operation would leave the vault without a daily-use slot.
    LastSlot,
    /// Too many slots (section 3.1).
    TooManySlots,
    /// The recovery code is malformed or its checksum is wrong.
    BadRecoveryCode,
    /// The OS random number generator failed.
    Random,
    /// The two files belong to different vaults.
    DifferentVault,
    /// The other copy's header does not verify under this vault key: the key
    /// was rotated on another device, or the file was tampered with.
    DifferentKey,
    /// The other copy is locked with a vault key this vault retired in a
    /// revoke, so it is an old copy, not news (section 5.1).
    RetiredKey,
    /// A setting's name or value is empty or too long (section 5.2).
    BadSetting,
    /// Only the person who made the shared collection can change who is in it.
    NotOwner,
    /// A shared collection's member list is missing, not signed by its
    /// owner, or does not match the file's slots (section 5.3).
    MembershipNotSigned,
    /// That person is already a member of the shared collection.
    AlreadyMember,
    /// A signed message (signal, registry record) did not verify: one or
    /// both signature halves are wrong, or the key is not the right kind.
    BadSignature,
    /// A recovery share (recovery-split.md 2.1) is malformed, out of range,
    /// or its checksum is wrong.
    BadShare,
    /// Fewer than `k` shares were given to combine.
    TooFewShares,
    /// The shares do not belong to one split: a duplicate `x`, or different
    /// `k`, `n` or `set_id`.
    ShareConflict,
    /// Split parameters are out of range: `2 <= k <= n <= 10`
    /// (recovery-split.md section 1).
    BadSplit,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Error::Malformed => "malformed vault file",
            Error::Unsupported => "unsupported format version or algorithm",
            Error::NonCanonical => "non-canonical header encoding",
            Error::KdfOutOfBounds => "KDF parameters out of bounds",
            Error::KdfOutOfMemory => {
                "not enough memory for this vault's key derivation (Argon2id); \
                 close other programs, or raise the memory lock limit"
            }
            Error::WrongFactor => "wrong password or factor",
            Error::CorruptSlot => "corrupt keyslot",
            Error::HeaderTampered => "header MAC mismatch",
            Error::CorruptBody => "corrupt body",
            Error::CorruptItem => "corrupt item",
            Error::ItemAltered => "this sealed item was altered",
            Error::FactorMismatch => "factor does not fit this slot",
            Error::NotFound => "not found",
            Error::LastSlot => "would remove the last daily-use slot",
            Error::TooManySlots => "too many slots",
            Error::BadRecoveryCode => "bad recovery code",
            Error::Random => "random number generator failed",
            Error::DifferentVault => "the files belong to different vaults",
            Error::DifferentKey => "the other copy is locked with a different vault key",
            Error::RetiredKey => {
                "the other copy uses a vault key that was revoked; it is an old copy and was not merged"
            }
            Error::BadSetting => "setting name or value is empty or too long",
            Error::NotOwner => {
                "only the person who made this shared collection can change its members"
            }
            Error::MembershipNotSigned => {
                "this shared collection's member list is not signed by its owner; it was not opened"
            }
            Error::AlreadyMember => "that person is already a member",
            Error::BadSignature => "signature does not verify",
            Error::BadShare => "recovery share is malformed or its checksum is wrong",
            Error::TooFewShares => "not enough shares to rebuild the secret",
            Error::ShareConflict => {
                "shares do not belong to one split: duplicate x, or different k, n or set_id"
            }
            Error::BadSplit => "split parameters out of range: 2 <= k <= n <= 10",
        };
        f.write_str(s)
    }
}

impl core::error::Error for Error {}
