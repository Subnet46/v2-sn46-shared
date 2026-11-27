//! Our own token count: a cross-check and a fallback, never the primary bill.

use crate::request::ServingMode;
use crate::units::Tokens;

/// Counts tokens for the launch model with its published tokenizer and chat template.
///
/// Experiment I: our count equalled the provider's `prompt_tokens` on all 21 recorded real calls,
/// with zero tolerance, once the serving mode was known. So this is exact enough to be the hold
/// bound (which is why it runs before the hold, on a blocking pool) and to detect a wrong serving
/// mode from the prompt count alone. Thinking mode adds 24 to 26 tokens depending on the first
/// message.
///
/// Implementation notes from the experiment: the published chat template is cubic in message count
/// under `minijinja` (801 messages took 8 s), so it is ported by hand; long inputs are encoded in
/// pieces; a prefix cache makes a repeated conversation cost about 10 us. A customer typing the
/// model's turn markers gets real control tokens: what providers do with them is untested.
pub trait TokenCounter: Send + Sync {
    /// Prompt tokens for a request body rendered in `mode`. `None` for a body it declines (image or
    /// audio parts, shapes the template port does not cover): such a request is refused, not
    /// guessed.
    fn prompt_tokens(&self, body: &[u8], mode: ServingMode) -> Option<u64>;
    /// The larger rendering, for the hold: thinking mode, whatever mode was asked for.
    fn prompt_tokens_upper(&self, body: &[u8]) -> Option<u64>;
    /// Tokens in delivered text: what a cancelled or interrupted stream is counted by, since no
    /// usage arrives.
    fn text_tokens(&self, text: &str) -> u64;
}

/// Whether the provider ran the mode we asked for, judged from the response alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeVerdict {
    AsRequested,
    /// Thinking ran although it was forced off: reasoning tokens above zero, or prompt tokens above
    /// our count by more than the tolerance (thinking mode prepends a 24 to 26 token
    /// instruction; experiments E, I, J). The prompt count is the reliable signal: one real
    /// call ran thinking with no reasoning tokens or text at all. The slot is
    /// flagged; repeated, it leaves the whitelist.
    ThinkingRan,
    Unknown,
}

/// How far a provider's count may sit from ours before the slot is flagged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CountTolerance {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
}

pub fn judge_mode(
    ours_prompt: Option<u64>,
    provider: Tokens,
    tolerance: CountTolerance,
) -> ModeVerdict {
    if provider.reasoning() > 0 {
        return ModeVerdict::ThinkingRan;
    }
    match ours_prompt {
        Some(ours) if provider.prompt() > ours.saturating_add(tolerance.prompt_tokens) => {
            ModeVerdict::ThinkingRan
        }
        Some(_) => ModeVerdict::AsRequested,
        None => ModeVerdict::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::units::TokenCounts;

    #[test]
    fn the_pong_probe_from_the_real_calls() {
        let tol = CountTolerance { prompt_tokens: 2, completion_tokens: 2 };
        let t = |prompt, completion, reasoning| {
            Tokens::new(TokenCounts {
                prompt: prompt,
                cached: 0,
                completion: completion,
                reasoning: reasoning,
            })
            .unwrap()
        };
        assert_eq!(judge_mode(Some(12), t(12, 3, 0), tol), ModeVerdict::AsRequested);
        assert_eq!(judge_mode(Some(12), t(38, 13, 0), tol), ModeVerdict::ThinkingRan);
        assert_eq!(judge_mode(Some(12), t(12, 13, 10), tol), ModeVerdict::ThinkingRan);
        assert_eq!(judge_mode(None, t(38, 3, 0), tol), ModeVerdict::Unknown);
    }
}
