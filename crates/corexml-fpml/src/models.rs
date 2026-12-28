//! Typed FpML 5.13/5.14 message models preserving exact lexical monetary and rate values.

use crate::error::FpmlVersion;

/// FpML message header (`header`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FpmlHeader {
    /// Message identifier (`messageId`).
    pub message_id: Option<String>,
    /// Optional `messageIdScheme` attribute.
    pub message_id_scheme: Option<String>,
    /// Sender (`sentBy`).
    pub sent_by: Option<String>,
    /// Recipient (`sendTo`).
    pub send_to: Option<String>,
    /// Creation timestamp (`creationTimestamp`).
    pub creation_timestamp: Option<String>,
    /// Optional correlation identifier (`correlationId`).
    pub correlation_id: Option<String>,
    /// Optional conversation identifier (`conversationId`).
    pub conversation_id: Option<String>,
}

/// FpML party element (`party`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FpmlParty {
    /// Party element `id` attribute.
    pub id: String,
    /// Party identifier text (`partyId`).
    pub party_id: Option<String>,
    /// Optional `partyIdScheme` attribute.
    pub party_id_scheme: Option<String>,
    /// Optional `partyName`.
    pub party_name: Option<String>,
}

/// Exact monetary notional preserving raw lexical text (zero binary float/double rounding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FpmlNotional {
    /// Optional ISO 4217 currency code.
    pub currency: Option<String>,
    /// Exact lexical amount string.
    pub raw_amount: String,
}

impl FpmlNotional {
    /// Parses `raw_amount` into an exact scaled `i128` value `(mantissa, scale)` where
    /// `value = mantissa * 10^(-scale)`, returning `None` if scientific notation or overflow occurs.
    #[must_use]
    pub fn as_exact_scaled_i128(&self) -> Option<(i128, u32)> {
        let s = self.raw_amount.trim();
        let (neg, body) = if let Some(r) = s.strip_prefix('-') {
            (true, r)
        } else if let Some(r) = s.strip_prefix('+') {
            (false, r)
        } else {
            (false, s)
        };
        if body.is_empty() || body.contains(['e', 'E']) {
            return None;
        }
        let mut mantissa = 0i128;
        let mut scale = 0u32;
        let mut seen_dot = false;
        let mut saw_digit = false;
        for b in body.bytes() {
            if b.is_ascii_digit() {
                saw_digit = true;
                mantissa = mantissa
                    .checked_mul(10)?
                    .checked_add(i128::from(b.saturating_sub(b'0')))?;
                if seen_dot {
                    scale = scale.checked_add(1)?;
                }
            } else if b == b'.' && !seen_dot {
                seen_dot = true;
            } else {
                return None;
            }
        }
        if !saw_digit {
            return None;
        }
        if neg {
            mantissa = mantissa.checked_neg()?;
        }
        Some((mantissa, scale))
    }
}

/// Party trade identifier inside `tradeHeader`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FpmlPartyTradeIdentifier {
    /// Internal `partyReference/@href`.
    pub party_reference_href: Option<String>,
    /// Trade identifier (`tradeId`).
    pub trade_id: Option<String>,
    /// Optional `tradeIdScheme`.
    pub trade_id_scheme: Option<String>,
}

/// Interest-rate swap stream (`swapStream`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FpmlSwapLeg {
    /// Optional `swapStream/@id`.
    pub id: Option<String>,
    /// Optional `payerPartyReference/@href`.
    pub payer_party_href: Option<String>,
    /// Optional `receiverPartyReference/@href`.
    pub receiver_party_href: Option<String>,
    /// Optional notional amount.
    pub notional: Option<FpmlNotional>,
    /// Exact lexical fixed rate (`fixedRateSchedule/initialValue`).
    pub raw_fixed_rate: Option<String>,
    /// Floating rate index (`floatingRateIndex`).
    pub floating_rate_index: Option<String>,
    /// Effective unadjusted date.
    pub effective_date: Option<String>,
    /// Termination unadjusted date.
    pub termination_date: Option<String>,
}

/// Single FpML trade (`trade`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FpmlTrade {
    /// Optional `trade/@id`.
    pub id: Option<String>,
    /// Trade date (`tradeDate`).
    pub trade_date: Option<String>,
    /// Declared `partyTradeIdentifier` entries.
    pub party_trade_identifiers: Vec<FpmlPartyTradeIdentifier>,
    /// Product local name (e.g. `swap`).
    pub product_type: Option<String>,
    /// Trade-level notional, if present.
    pub notional: Option<FpmlNotional>,
    /// Effective date, if present.
    pub effective_date: Option<String>,
    /// Termination date, if present.
    pub termination_date: Option<String>,
    /// Swap streams declared under `swap`.
    pub swap_streams: Vec<FpmlSwapLeg>,
}

/// Parsed FpML 5.13/5.14 message envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FpmlMessage {
    /// Root message local name (e.g. `dataDocument` or `requestConfirmation`).
    pub message_type: String,
    /// FpML namespace URI of the root element.
    pub namespace_uri: String,
    /// Parsed FpML specification version.
    pub version: FpmlVersion,
    /// Raw `fpmlVersion` attribute value.
    pub raw_version: Option<String>,
    /// Parsed message header, if present.
    pub header: Option<FpmlHeader>,
    /// Declared parties in document order.
    pub parties: Vec<FpmlParty>,
    /// Declared trades in document order.
    pub trades: Vec<FpmlTrade>,
}
