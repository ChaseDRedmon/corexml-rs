//! Bounded `<SegmentTimeline>` expander rejecting `r < -1` and capping `r == -1` / huge `r`.

use crate::duration::DashDuration;
use crate::error::{DashError, DashLimits};
use crate::models::{DashExpandedSegment, DashSegmentTemplate, DashSegmentTimelineEntry};

/// Expands DASH `<SegmentTimeline>` entries with strict DoS bounds.
#[derive(Debug, Default, Clone, Copy)]
pub struct SegmentTimelineExpander;

impl SegmentTimelineExpander {
    /// Expands `template.segment_timeline` using `template.timescale` and `template.start_number`.
    pub fn expand_template(
        template: &DashSegmentTemplate,
        period_duration: Option<DashDuration>,
        limits: &DashLimits,
    ) -> Result<Vec<DashExpandedSegment>, DashError> {
        Self::expand_entries(
            &template.segment_timeline,
            template.timescale,
            template.start_number,
            period_duration,
            limits,
        )
    }

    /// Expands raw `<S>` timeline entries with strict repeat and total-segment caps.
    pub fn expand_entries(
        entries: &[DashSegmentTimelineEntry],
        timescale: i64,
        start_number: i64,
        period_duration: Option<DashDuration>,
        limits: &DashLimits,
    ) -> Result<Vec<DashExpandedSegment>, DashError> {
        limits.validate()?;
        if timescale <= 0 {
            return Err(DashError::new(
                "DASH_INVALID_TIMESCALE",
                "SegmentTemplate timescale must be positive.",
            ));
        }
        if entries.len() > limits.max_segment_timeline_entries {
            return Err(DashError::new(
                "DASH_LIMIT_TIMELINE_ENTRIES",
                format!(
                    "SegmentTimeline entry count ({}) exceeds max_segment_timeline_entries ({}).",
                    entries.len(),
                    limits.max_segment_timeline_entries
                ),
            ));
        }

        let period_end_ticks: Option<i128> = match period_duration {
            Some(pd) => {
                if pd.is_negative() {
                    return Err(DashError::new(
                        "DASH_INVALID_PERIOD_DURATION",
                        "Period duration cannot be negative.",
                    ));
                }
                Some(
                    pd.seconds_numerator()
                        .checked_mul(i128::from(timescale))
                        .and_then(|v| v.checked_div(pd.seconds_denominator()))
                        .ok_or_else(overflow_err)?,
                )
            }
            None => None,
        };

        let mut out = Vec::with_capacity(entries.len().min(limits.max_expanded_segments));
        let mut current_time = 0i64;
        let mut seg_number = start_number;

        for (i, entry) in entries.iter().enumerate() {
            if entry.duration <= 0 {
                return Err(DashError::new(
                    "DASH_INVALID_SEGMENT_DURATION",
                    format!(
                        "SegmentTimeline <S> duration must be positive, found {}.",
                        entry.duration
                    ),
                ));
            }
            if let Some(explicit_t) = entry.start_time {
                current_time = explicit_t;
            }

            let repeats = if entry.repeat_count < -1 {
                return Err(DashError::new(
                    "DASH_NEGATIVE_REPEAT_REJECTED",
                    format!(
                        "Invalid negative repeat count r={}. Only r >= -1 is allowed.",
                        entry.repeat_count
                    ),
                ));
            } else if entry.repeat_count == -1 {
                let target_end_ticks = if let Some(next_t) =
                    entries.get(i.saturating_add(1)).and_then(|e| e.start_time)
                {
                    i128::from(next_t)
                } else if let Some(p_end) = period_end_ticks {
                    p_end
                } else {
                    return Err(DashError::new(
                        "DASH_UNBOUNDED_NEGATIVE_REPEAT",
                        "Repeat count r=-1 requires a following explicit @t or a bounded Period duration.",
                    ));
                };
                let cur_128 = i128::from(current_time);
                if target_end_ticks <= cur_128 {
                    return Err(DashError::new(
                        "DASH_INVALID_NEGATIVE_REPEAT_RANGE",
                        "Repeat count r=-1 target end time must exceed the current segment time.",
                    ));
                }
                let span_ticks = target_end_ticks
                    .checked_sub(cur_128)
                    .ok_or_else(overflow_err)?;
                let seg_count = span_ticks
                    .checked_sub(1)
                    .and_then(|v| v.checked_div(i128::from(entry.duration)))
                    .and_then(|v| v.checked_add(1))
                    .ok_or_else(overflow_err)?;
                let r_128 = seg_count.checked_sub(1).ok_or_else(overflow_err)?;
                if r_128 > i128::from(limits.max_repeat_count_per_entry) {
                    return Err(DashError::new(
                        "DASH_LIMIT_REPEAT_COUNT",
                        format!(
                            "Expanded r=-1 repeat count ({r_128}) exceeds max_repeat_count_per_entry ({}).",
                            limits.max_repeat_count_per_entry
                        ),
                    ));
                }
                i64::try_from(r_128).map_err(|_| overflow_err())?
            } else {
                if entry.repeat_count > limits.max_repeat_count_per_entry {
                    return Err(DashError::new(
                        "DASH_LIMIT_REPEAT_COUNT",
                        format!(
                            "SegmentTimeline repeat count r={} exceeds max_repeat_count_per_entry ({}).",
                            entry.repeat_count, limits.max_repeat_count_per_entry
                        ),
                    ));
                }
                entry.repeat_count
            };

            let total_for_entry_i64 = repeats.checked_add(1).ok_or_else(overflow_err)?;
            let total_for_entry =
                usize::try_from(total_for_entry_i64).map_err(|_| overflow_err())?;
            if total_for_entry > limits.max_expanded_segments.saturating_sub(out.len()) {
                return Err(DashError::new(
                    "DASH_LIMIT_EXPANDED_SEGMENTS",
                    format!(
                        "Expanded segment count exceeds max_expanded_segments ({}).",
                        limits.max_expanded_segments
                    ),
                ));
            }
            for _ in 0..total_for_entry {
                out.push(DashExpandedSegment {
                    number: seg_number,
                    start_time: current_time,
                    duration: entry.duration,
                    timescale,
                });
                current_time = current_time
                    .checked_add(entry.duration)
                    .ok_or_else(overflow_err)?;
                seg_number = seg_number.checked_add(1).ok_or_else(overflow_err)?;
            }
        }
        Ok(out)
    }
}

fn overflow_err() -> DashError {
    DashError::new(
        "DASH_TIMELINE_OVERFLOW",
        "SegmentTimeline calculation overflowed.",
    )
}
