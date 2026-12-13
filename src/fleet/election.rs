use crate::config::valid_watcher_id;
use anyhow::{Context, Result, anyhow, ensure};
use ring::digest::{Context as DigestContext, SHA256};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const VOTE_TTL: Duration = Duration::from_secs(30);
pub const LEADER_TTL: Duration = Duration::from_secs(15);

/// All voters and candidates must use the same fixed roster. A registered
/// watcher may stand for election even if it is not a voter.
#[derive(Clone, Debug)]
pub struct Roster {
    id: String,
    voter_ids: Vec<String>,
}

impl Roster {
    pub fn new(mut voter_ids: Vec<String>) -> Result<Self> {
        ensure!(!voter_ids.is_empty(), "the fleet voter roster is empty");
        ensure!(
            voter_ids.iter().all(|id| valid_watcher_id(id)),
            "the fleet voter roster contains an invalid watcher ID"
        );
        voter_ids.sort_unstable();
        ensure!(
            voter_ids.windows(2).all(|pair| pair[0] != pair[1]),
            "the fleet voter roster contains a duplicate watcher ID"
        );

        let mut digest = DigestContext::new(&SHA256);
        digest.update(b"netbird-watcher fleet voter roster v1\0");
        for id in &voter_ids {
            digest.update(id.as_bytes());
            digest.update(b"\0");
        }
        let id = digest
            .finish()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(Self { id, voter_ids })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn voter_ids(&self) -> &[String] {
        &self.voter_ids
    }

    pub fn quorum(&self) -> usize {
        self.voter_ids.len() / 2 + 1
    }

    fn contains(&self, id: &str) -> bool {
        self.voter_ids
            .binary_search_by(|voter| voter.as_str().cmp(id))
            .is_ok()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct VoteRequest {
    pub roster_id: String,
    pub candidate_id: String,
    pub lease_nonce: [u8; 16],
    pub round: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Vote {
    pub voter_id: String,
    pub request: VoteRequest,
}

struct Grant {
    request: VoteRequest,
    until: Instant,
}

pub struct Voter {
    roster: Roster,
    voter_id: String,
    eligible_at: Instant,
    grant: Mutex<Option<Grant>>,
}

impl Voter {
    pub fn new(roster: Roster, voter_id: &str, now: Instant) -> Result<Self> {
        ensure!(roster.contains(voter_id), "watcher is not a fleet voter");
        Ok(Self {
            roster,
            voter_id: voter_id.to_owned(),
            // After a restart a vote from the previous process may still be
            // valid. Quarantine for the full vote lifetime before granting.
            eligible_at: now
                .checked_add(VOTE_TTL)
                .context("invalid voter start time")?,
            grant: Mutex::new(None),
        })
    }

    pub fn holder(&self, now: Instant) -> Option<String> {
        let grant = self.grant.lock().ok()?;
        let current = grant.as_ref().filter(|current| now < current.until)?;
        Some(current.request.candidate_id.clone())
    }

    /// The caller obtains the candidate ID from the authenticated peer, not the
    /// request body.
    pub fn grant(
        &self,
        authenticated_candidate: &str,
        request: &VoteRequest,
        now: Instant,
    ) -> Option<Vote> {
        if now < self.eligible_at
            || request.roster_id != self.roster.id()
            || request.candidate_id != authenticated_candidate
            || !valid_watcher_id(authenticated_candidate)
            || request.round == 0
        {
            return None;
        }

        let mut grant = self.grant.lock().ok()?;
        if let Some(previous) = grant.as_ref() {
            let same_campaign = previous.request.candidate_id == request.candidate_id
                && previous.request.lease_nonce == request.lease_nonce;
            if same_campaign && request.round <= previous.request.round {
                return (request.round == previous.request.round && now < previous.until)
                    .then(|| self.vote(request));
            }
            if !same_campaign && now < previous.until {
                return None;
            }
        }

        let mut until = now.checked_add(VOTE_TTL)?;
        if let Some(previous) = grant.as_ref() {
            until = until.max(previous.until);
        }
        *grant = Some(Grant {
            request: request.clone(),
            until,
        });
        Some(self.vote(request))
    }

    fn vote(&self, request: &VoteRequest) -> Vote {
        Vote {
            voter_id: self.voter_id.clone(),
            request: request.clone(),
        }
    }
}

pub struct Campaign {
    roster: Roster,
    candidate_id: String,
    nonce: [u8; 16],
    round: u64,
}

impl Campaign {
    pub fn new(roster: Roster, candidate_id: &str) -> Result<Self> {
        ensure!(valid_watcher_id(candidate_id), "invalid fleet candidate ID");
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce)
            .map_err(|_| anyhow!("could not generate a fleet campaign nonce"))?;
        Ok(Self {
            roster,
            candidate_id: candidate_id.to_owned(),
            nonce,
            round: 0,
        })
    }

    pub fn attempt(&mut self, now: Instant) -> Result<LeaseAttempt> {
        self.round = self
            .round
            .checked_add(1)
            .context("fleet campaign exhausted")?;
        Ok(LeaseAttempt {
            roster: self.roster.clone(),
            request: VoteRequest {
                roster_id: self.roster.id().to_owned(),
                candidate_id: self.candidate_id.clone(),
                lease_nonce: self.nonce,
                round: self.round,
            },
            acknowledged_voters: BTreeSet::new(),
            // Start the shorter leader timer before sending requests. Delayed
            // responses consume its budget rather than extending it. The gap
            // accounts for clock drift while both clocks advance normally.
            deadline: now
                .checked_add(LEADER_TTL)
                .context("invalid attempt start time")?,
        })
    }
}

pub struct LeaseAttempt {
    roster: Roster,
    request: VoteRequest,
    acknowledged_voters: BTreeSet<String>,
    deadline: Instant,
}

impl LeaseAttempt {
    pub fn request(&self) -> &VoteRequest {
        &self.request
    }

    /// The caller obtains the voter ID from the authenticated peer, not the
    /// response body. Returns whether this response added a new voter.
    pub fn record(&mut self, authenticated_voter: &str, vote: &Vote) -> bool {
        vote.voter_id == authenticated_voter
            && self.roster.contains(authenticated_voter)
            && vote.request == self.request
            && self.acknowledged_voters.insert(vote.voter_id.clone())
    }

    pub fn finish(self, now: Instant) -> Option<Lease> {
        (self.acknowledged_voters.len() >= self.roster.quorum() && now < self.deadline).then_some(
            Lease {
                deadline: self.deadline,
            },
        )
    }
}

pub struct Lease {
    deadline: Instant,
}

impl Lease {
    pub fn is_active(&self, now: Instant) -> bool {
        now < self.deadline
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roster(ids: &[&str]) -> Roster {
        Roster::new(ids.iter().map(|id| (*id).to_owned()).collect()).unwrap()
    }

    fn voters(roster: &Roster, now: Instant) -> Vec<Voter> {
        roster
            .voter_ids()
            .iter()
            .map(|id| Voter::new(roster.clone(), id, now).unwrap())
            .collect()
    }

    fn record_grant(attempt: &mut LeaseAttempt, voter: &Voter, now: Instant) -> bool {
        let request = attempt.request();
        let vote = voter.grant(&request.candidate_id, request, now);
        vote.is_some_and(|vote| attempt.record(&voter.voter_id, &vote))
    }

    #[test]
    fn fixed_roster_has_a_canonical_id_and_a_strict_majority() {
        let a = roster(&["c", "a", "b"]);
        let b = roster(&["a", "b", "c"]);
        assert_eq!(a.id(), b.id());
        assert_ne!(a.id(), roster(&["a", "bc"]).id());
        assert_ne!(roster(&["ab", "c"]).id(), roster(&["a", "bc"]).id());
        assert_eq!(a.voter_ids(), &["a", "b", "c"]);
        assert_eq!(a.quorum(), 2);
        assert_eq!(roster(&["a"]).quorum(), 1);
        assert_eq!(roster(&["a", "b"]).quorum(), 2);
        assert!(Roster::new(Vec::new()).is_err());
        assert!(Roster::new(vec!["same".to_owned(); 2]).is_err());
        assert!(Roster::new(vec!["invalid member".to_owned()]).is_err());
        assert!(Voter::new(a, "observer", Instant::now()).is_err());
    }

    #[test]
    fn a_partition_cannot_elect_a_second_leader_with_an_intersecting_vote() {
        let roster = roster(&["a", "b", "c"]);
        let start = Instant::now();
        let voters = voters(&roster, start);
        let ready = start + VOTE_TTL;
        let mut first = Campaign::new(roster.clone(), "observer").unwrap();
        let mut second = Campaign::new(roster, "c").unwrap();
        let mut election = first.attempt(ready).unwrap();
        assert!(record_grant(&mut election, &voters[0], ready));
        assert!(record_grant(&mut election, &voters[1], ready));
        let lease = election.finish(ready).unwrap();

        let mut election = second.attempt(ready).unwrap();
        assert!(record_grant(&mut election, &voters[2], ready));
        assert!(!record_grant(&mut election, &voters[1], ready));
        assert!(election.finish(ready).is_none());
        assert!(lease.is_active(ready));
        assert!(!lease.is_active(lease.deadline()));

        let expired = ready + VOTE_TTL;
        let mut election = second.attempt(expired).unwrap();
        assert!(record_grant(&mut election, &voters[1], expired));
        assert!(record_grant(&mut election, &voters[2], expired));
        assert!(election.finish(expired).unwrap().is_active(expired));
    }

    #[test]
    fn renewal_extends_matching_grants_but_a_replayed_round_does_not() {
        let roster = roster(&["a"]);
        let start = Instant::now();
        let ready = start + VOTE_TTL;
        let voter = Voter::new(roster.clone(), "a", start).unwrap();
        let mut campaign = Campaign::new(roster.clone(), "a").unwrap();
        let mut first = campaign.attempt(ready).unwrap();
        let first_request = first.request().clone();
        assert!(record_grant(&mut first, &voter, ready));
        let first = first.finish(ready).unwrap();

        let renewal_start = ready + Duration::from_secs(10);
        let mut renewal = campaign.attempt(renewal_start).unwrap();
        let renewal_request = renewal.request().clone();
        assert!(record_grant(&mut renewal, &voter, renewal_start));
        let renewal = renewal.finish(renewal_start).unwrap();
        assert_eq!(renewal.deadline(), renewal_start + LEADER_TTL);
        assert!(renewal.is_active(first.deadline()));
        assert!(voter.grant("a", &first_request, renewal_start).is_none());

        let mut challenger = Campaign::new(roster, "observer").unwrap();
        let original_expiry = ready + VOTE_TTL;
        assert!(
            voter
                .grant("a", &renewal_request, original_expiry)
                .is_some()
        );
        let early_attempt = challenger.attempt(original_expiry).unwrap();
        assert!(
            voter
                .grant("observer", early_attempt.request(), original_expiry)
                .is_none()
        );

        let renewal_expiry = renewal_start + VOTE_TTL;
        let mut next = challenger.attempt(renewal_expiry).unwrap();
        assert!(voter.grant("a", &renewal_request, renewal_expiry).is_none());
        assert!(record_grant(&mut next, &voter, renewal_expiry));
    }

    #[test]
    fn votes_must_match_the_peer_roster_and_attempt_and_are_counted_once() {
        let roster = roster(&["a", "b"]);
        let start = Instant::now();
        let ready = start + VOTE_TTL;
        let voters = voters(&roster, start);
        let mut campaign = Campaign::new(roster, "observer").unwrap();
        let mut first = campaign.attempt(ready).unwrap();
        let request = first.request().clone();

        assert!(
            voters[0]
                .grant("different-watcher", &request, ready)
                .is_none()
        );
        let mut forged = request.clone();
        forged.roster_id = "different-roster".to_owned();
        assert!(voters[0].grant("observer", &forged, ready).is_none());
        forged = request.clone();
        forged.round = 0;
        assert!(voters[0].grant("observer", &forged, ready).is_none());

        let vote = voters[0].grant("observer", &request, ready).unwrap();
        assert!(!first.record("b", &vote));
        let mut forged = vote.clone();
        forged.voter_id = "unknown-watcher".to_owned();
        assert!(!first.record("unknown-watcher", &forged));
        assert!(first.record("a", &vote));
        assert!(!first.record("a", &vote));
        assert!(first.finish(ready).is_none());

        let mut renewal = campaign.attempt(ready).unwrap();
        assert!(!renewal.record("a", &vote));
        assert!(record_grant(&mut renewal, &voters[0], ready));
        assert!(record_grant(&mut renewal, &voters[1], ready));
        assert!(renewal.finish(ready + LEADER_TTL).is_none());
    }

    #[test]
    fn a_voter_restart_cannot_unlock_an_existing_vote() {
        let roster = roster(&["a"]);
        let start = Instant::now();
        let ready = start + VOTE_TTL;
        let voter = Voter::new(roster.clone(), "a", start).unwrap();
        let mut first = Campaign::new(roster.clone(), "leader").unwrap();
        let mut boot_attempt = first.attempt(start).unwrap();
        assert!(!record_grant(&mut boot_attempt, &voter, start));
        let mut attempt = first.attempt(ready).unwrap();
        assert!(record_grant(&mut attempt, &voter, ready));
        assert!(attempt.finish(ready).is_some());

        let restarted = ready + Duration::from_secs(1);
        let mut second = Campaign::new(roster.clone(), "leader").unwrap();
        let mut attempt = second.attempt(restarted).unwrap();
        assert!(!record_grant(&mut attempt, &voter, restarted));
        drop(voter);

        let voter = Voter::new(roster, "a", restarted).unwrap();
        assert!(!record_grant(&mut attempt, &voter, restarted));
        assert!(attempt.finish(restarted).is_none());
        let eligible = restarted + VOTE_TTL;
        let mut attempt = second.attempt(eligible).unwrap();
        assert!(record_grant(&mut attempt, &voter, eligible));
        assert!(attempt.finish(eligible).unwrap().is_active(eligible));
    }
}
