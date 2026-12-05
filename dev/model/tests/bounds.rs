//! The bounds `specs/doorbell.md` §12 states, held by the model; and the
//! model's schedule checked against the client's.
#![allow(clippy::unwrap_used)]

use siggy_rendezvous_model::schedule::{period_ms, slot_at_or_after, windows};
use siggy_rendezvous_model::{Case, Doorbell, Row, rows, run};

const TRIALS: usize = 4_000;

fn row(case: Case, label: &str) -> Row {
    *rows().iter().find(|r| r.case == case && r.label == label).unwrap()
}

/// The model's schedule is the client's, in milliseconds, for every level the
/// client allows.
#[test]
fn the_schedule_is_the_clients() {
    use siggy_client::schedule::PresenceSchedule;
    for phase in [0u64, 7, 959, 1_000, 1_919] {
        for max in 0u8..=6 {
            for since in [1_800_000_000u64, 1_800_000_013, 1_800_000_024, 1_800_000_025, 1_800_086_399] {
                let c: Vec<_> = PresenceSchedule::new(phase, max, since).unwrap().windows().take(20).collect();
                let last = c.last().unwrap().start * 1_000;
                let m = windows(phase * 1_000, max, since * 1_000, last);
                assert_eq!(m.len(), c.len(), "phase {phase} max {max} since {since}");
                for (a, b) in m.iter().zip(&c) {
                    assert_eq!((a.slot, a.level, a.start, a.end), (b.slot * 1_000, b.level, b.start * 1_000, b.end * 1_000));
                }
            }
        }
    }
    // Levels above 6 keep nesting: a level-7 slot is a level-6 slot.
    for phase in [0u64, 1_919] {
        let s = slot_at_or_after(phase * 1_000, 7, 1_800_000_000_000);
        assert_eq!(s % period_ms(6), (phase * 1_000) % period_ms(6));
    }
}

/// The baseline reproduces the specification's quoted figures within the
/// model's reconstruction (presence-schedule.md §5): median about 1.5 min,
/// 95th percentile about 15 min, and every pair within the schedule's bound.
#[test]
fn the_baseline_reproduces_todays_numbers() {
    let o = run(&row(Case::Baseline, "schedule alone (reconstructed)"), TRIALS, 1);
    assert!((60.0..=110.0).contains(&o.median()), "median {}", o.median());
    assert!((13.0 * 60.0..=18.0 * 60.0).contains(&o.p95()), "p95 {}", o.p95());
    assert_eq!(o.over_bound, 0);
    assert!(o.worst() <= 32.0 * 60.0 + 10.0);
}

/// Bound 1: with the transport delivering and the listener live, contact
/// follows the second arrival within 5 s (95th percentile) and 10 s (worst).
#[test]
fn a_delivered_ring_meets_in_seconds() {
    for case in [Case::AlwaysOnAndPage, Case::TwoPages] {
        for label in ["doorbell, cap 5", "doorbell, cap 6", "doorbell, cap 7"] {
            let o = run(&row(case, label), TRIALS, 2);
            assert!(o.p95() <= 5.0, "{case:?} {label}: p95 {}", o.p95());
            assert!(o.worst() <= 10.0, "{case:?} {label}: worst {}", o.worst());
        }
    }
}

/// Bound 2: whatever the doorbell does (rings lost, the transport down,
/// sockets dead), contact comes no later than the listener's next slot at its
/// fallback cap: the schedule still fires.
#[test]
fn the_schedule_holds_whatever_the_doorbell_does() {
    for r in rows() {
        let o = run(&r, TRIALS, 3);
        assert_eq!(o.over_bound, 0, "{:?} {}", r.case, r.label);
        if let Some(d) = r.doorbell {
            let cap = period_ms(d.fallback_level.max(5)) as f64 / 1_000.0;
            assert!(o.worst() <= cap + 10.0 + 15.0 * 60.0 * f64::from(u8::from(r.case == Case::Restart)), "{:?} {}", r.case, r.label);
        }
    }
    // Every ring lost: the schedule alone, at the fallback cap.
    let mute = Row { case: Case::AlwaysOnAndPage, label: "", doorbell: Some(Doorbell { loss: 1.0, ..Doorbell::IDEAL }) };
    let o = run(&mute, TRIALS, 4);
    assert_eq!(o.over_bound, 0);
    assert!(o.worst() <= 32.0 * 60.0 + 10.0);
}

/// Bound 3: with one ring in ten lost and the transport down 5% of the time,
/// the median stays under 5 s and the 95th percentile under 3 minutes.
#[test]
fn a_lossy_doorbell_still_helps() {
    for case in [Case::AlwaysOnAndPage, Case::TwoPages] {
        let o = run(&row(case, "cap 6, 10% lost, down 5%"), TRIALS, 5);
        assert!(o.p95() <= 180.0, "{case:?}: p95 {}", o.p95());
        assert!(o.median() <= 5.0, "{case:?}: median {}", o.median());
    }
}

/// Bound 4 (case C): a peer that listens again as soon as the connection looks
/// unwell is found within 10 s (95th percentile) of the other's return.
#[test]
fn listening_when_unwell_closes_the_restart_race() {
    let unwell = run(&row(Case::Restart, "doorbell, listen when unwell"), TRIALS, 6);
    let failed = run(&row(Case::Restart, "doorbell, listen when failed"), TRIALS, 6);
    assert!(unwell.p95() <= 10.0, "p95 {}", unwell.p95());
    assert!(failed.p95() > unwell.p95());
}

/// Bound 5: what a peer waiting at rest costs per day at the defaults: half
/// the signaller connections of today's schedule, a few doorbell connections.
#[test]
fn waiting_costs() {
    let today = run(&row(Case::AlwaysOnAndPage, "schedule alone, cap 5"), 10, 7);
    let ideal = run(&row(Case::AlwaysOnAndPage, "doorbell, cap 6"), 10, 7);
    let faulty = run(&row(Case::AlwaysOnAndPage, "cap 6, 10% lost, down 5%"), 10, 7);
    assert!((today.signaller_per_day - 90.0).abs() < 1e-9);
    assert!((ideal.signaller_per_day - 45.0).abs() < 1e-9);
    assert!(faulty.signaller_per_day <= 50.0);
    assert!((ideal.doorbell_per_day - 6.0).abs() < 1e-9);
    assert!(faulty.doorbell_per_day <= 15.0);
}

/// The table prints the same on every run.
#[test]
fn the_table_is_deterministic() {
    assert_eq!(siggy_rendezvous_model::table(200, 9), siggy_rendezvous_model::table(200, 9));
}
