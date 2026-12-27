//! Zero-Leak Control Signal Piggybacker (`PRT-04` FIXED).
//!
//! MAX-PARANOIA RULE:
//! Typing or reading a message MUST NEVER trigger an immediate network packet!
//! Pending control signals are bounded in memory, serializable for persistence, and ride
//! INSIDE the same 4096-byte real message cell (`MessageBody::BundledWithControl`) whenever
//! a real message is emitted — or inside the next scheduled constant-rate slot!

use serde::{Deserialize, Serialize};
use shadow_types::model::{ConversationId, MessageBody, MessageId};
use std::collections::BTreeMap;

const MAX_PENDING_IDS_PER_CONV: usize = 64;
const MAX_TRACKED_CONVS: usize = 512;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct PendingConvControls {
    delivered: Vec<MessageId>,
    read: Vec<MessageId>,
    is_typing: bool,
}

/// Bounded, persistable zero-leak control signal piggybacker.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ControlPiggybacker {
    pending: BTreeMap<ConversationId, PendingConvControls>,
}

impl ControlPiggybacker {
    fn enforce_conv_cap(&mut self, conv_id: ConversationId) {
        if !self.pending.contains_key(&conv_id)
            && self.pending.len() >= MAX_TRACKED_CONVS
            && let Some(&oldest) = self.pending.keys().next()
        {
            self.pending.remove(&oldest);
        }
    }

    pub fn mark_delivered(&mut self, conv_id: ConversationId, msg_id: MessageId) {
        self.enforce_conv_cap(conv_id);
        let entry = self.pending.entry(conv_id).or_default();
        if !entry.delivered.contains(&msg_id) {
            if entry.delivered.len() >= MAX_PENDING_IDS_PER_CONV {
                entry.delivered.remove(0);
            }
            entry.delivered.push(msg_id);
        }
    }

    pub fn mark_read(&mut self, conv_id: ConversationId, msg_id: MessageId) {
        self.enforce_conv_cap(conv_id);
        let entry = self.pending.entry(conv_id).or_default();
        if !entry.read.contains(&msg_id) {
            if entry.read.len() >= MAX_PENDING_IDS_PER_CONV {
                entry.read.remove(0);
            }
            entry.read.push(msg_id);
        }
    }

    pub fn set_typing(&mut self, conv_id: ConversationId, is_typing: bool) {
        self.enforce_conv_cap(conv_id);
        self.pending.entry(conv_id).or_default().is_typing = is_typing;
    }

    pub fn has_pending(&self, conv_id: &ConversationId) -> bool {
        self.pending
            .get(conv_id)
            .is_some_and(|e| !e.delivered.is_empty() || !e.read.is_empty() || e.is_typing)
    }

    /// Bundle any pending control signals for `conv_id` INSIDE the SAME 4096-byte real message
    /// cell via non-recursive `MessageBody::BundledWithControl` (`TYPES-01` FIXED: zero nesting!).
    pub fn bundle_with_message(
        &mut self,
        conv_id: ConversationId,
        primary: MessageBody,
    ) -> MessageBody {
        let Some(flat) = primary.to_flat() else {
            return primary;
        };
        let Some(entry) = self.pending.remove(&conv_id) else {
            return primary;
        };
        if entry.delivered.is_empty() && entry.read.is_empty() && !entry.is_typing {
            return primary;
        }
        MessageBody::BundledWithControl {
            primary: Box::new(flat),
            delivered_up_to: entry.delivered,
            read_up_to: entry.read,
            is_typing: entry.is_typing,
        }
    }

    /// Drain pending control flags for `conv_id` into a standalone `MessageBody::PiggybackedControl`
    /// ONLY when the shaper emits its next scheduled fixed-rate packet.
    pub fn take_for_scheduled_slot(&mut self, conv_id: ConversationId) -> Option<MessageBody> {
        let entry = self.pending.remove(&conv_id)?;
        if entry.delivered.is_empty() && entry.read.is_empty() && !entry.is_typing {
            return None;
        }
        Some(MessageBody::PiggybackedControl {
            delivered_up_to: entry.delivered,
            read_up_to: entry.read,
            is_typing: entry.is_typing,
        })
    }
}
