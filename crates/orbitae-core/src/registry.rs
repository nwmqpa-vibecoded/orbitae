//! Soft-state registry of verified announcements.
//!
//! Each lighthouse keeps one. There is **no consensus**: every record is
//! self-authenticating, the highest `seq` per node wins, and records expire.
//! Two lighthouses that saw the same records converge to the same table, and
//! the registry keeps working on both sides of a partition.

use std::collections::HashMap;

use crate::Result;
use crate::cert::NodeCert;
use crate::record::{Announcement, SignedAnnouncement};

#[derive(Debug, Clone)]
pub struct Entry {
    pub cert: NodeCert,
    pub announcement: Announcement,
    /// Kept verbatim so it can be forwarded to other lighthouses and nodes.
    pub signed: SignedAnnouncement,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Inserted,
    Replaced,
    /// Older or equal `seq` than what we hold: ignored (replay or reordering).
    Stale,
    /// Already expired on arrival.
    Expired,
}

#[derive(Debug, Default)]
pub struct Registry {
    entries: HashMap<String, Entry>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Verify and merge one record. Errors mean the record was invalid and dropped.
    pub fn merge(
        &mut self,
        signed: SignedAnnouncement,
        ca_pem: &str,
        now_unix: i64,
    ) -> Result<Outcome> {
        let (cert, announcement) = signed.verify(ca_pem, now_unix)?;
        if announcement.expires_at() <= now_unix {
            return Ok(Outcome::Expired);
        }
        let entry = Entry {
            cert,
            announcement,
            signed,
        };
        Ok(match self.entries.get(&entry.announcement.node) {
            Some(current) if current.announcement.seq >= entry.announcement.seq => Outcome::Stale,
            Some(_) => {
                self.entries.insert(entry.announcement.node.clone(), entry);
                Outcome::Replaced
            }
            None => {
                self.entries.insert(entry.announcement.node.clone(), entry);
                Outcome::Inserted
            }
        })
    }

    /// Drop expired records (by TTL or by certificate expiry).
    pub fn expire(&mut self, now_unix: i64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, e| {
            e.announcement.expires_at() > now_unix && e.cert.not_after_unix > now_unix
        });
        before - self.entries.len()
    }

    pub fn get(&self, node: &str) -> Option<&Entry> {
        self.entries.get(node)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Entry> {
        self.entries.values()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
