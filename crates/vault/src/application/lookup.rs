//! Reading records that may be damaged, and clean-up that goes past them.

use custody::CustodyError;

use super::ports::KeyValue;

/// What is under a key: nothing, bytes that do not decode (damage, or a
/// record a later version wrote before a rollback), or a record.
pub(super) enum Lookup<T> {
    Missing,
    Unreadable,
    Found(T),
}

impl<T> Lookup<T> {
    /// An error means that the store failed, never that the record is bad.
    pub fn of(kv: &impl KeyValue, key: &str, decode: impl Fn(&[u8]) -> Option<T>) -> Result<Self, CustodyError> {
        Ok(match kv.get(key)? {
            None => Self::Missing,
            Some(bytes) => decode(&bytes).map_or(Self::Unreadable, Self::Found),
        })
    }

    /// For whoever cannot go on without the record.
    pub fn required(self) -> Result<Option<T>, CustodyError> {
        match self {
            Self::Missing => Ok(None),
            Self::Unreadable => Err(CustodyError::VaultUnavailable),
            Self::Found(record) => Ok(Some(record)),
        }
    }
}

/// What one batch of clean-up did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Swept {
    /// Records that went.
    pub gone: u64,
    /// Index entries moved out of the way because what they name does not
    /// read. Their records stay, and stay counted against the ceilings.
    pub set_aside: u64,
    /// Whether more may be waiting.
    pub more: bool,
}

impl Swept {
    /// Runs up to `batches` batches and says how many records went. If any
    /// entry was set aside it fails, after doing all the work: that is how
    /// the damage is seen, once.
    pub(super) fn all(
        batches: usize,
        mut batch: impl FnMut() -> Result<Self, CustodyError>,
    ) -> Result<u64, CustodyError> {
        let (mut gone, mut set_aside) = (0u64, 0u64);
        for _ in 0..batches {
            let swept = batch()?;
            gone = gone.saturating_add(swept.gone);
            set_aside = set_aside.saturating_add(swept.set_aside);
            if !swept.more {
                break;
            }
        }
        if set_aside > 0 { Err(CustodyError::VaultUnavailable) } else { Ok(gone) }
    }
}
