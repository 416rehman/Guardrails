// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Barrier;
use std::thread;

use grdr_ports::{KvSnapshotRepo, OperatorKvRepo, OrgId, SingleCtx, TenantCtx};

const WRITERS: usize = 2;
const ROUNDS: usize = 64;
const NAMESPACE: &str = "race";

/// Two writers release together on the same key and both try a conditional write. Whatever the
/// back end, exactly one of them wins each round, for an insert into an empty slot and for an
/// update of an existing value alike, and the stored value is the winner's.
pub fn assert_kv_conditional_write_race<S>(store: &S) -> Result<(), String>
where
    S: KvSnapshotRepo + OperatorKvRepo + Sync,
{
    let org = OrgId::new("org-kv-race").map_err(|e| e.to_string())?;
    let single = SingleCtx::new(org);
    let read = TenantCtx::Single(single.clone());

    for round in 0..ROUNDS {
        let insert_key = format!("insert-{round}");
        let update_key = format!("update-{round}");
        let seed = "{\"seed\":true}";
        store
            .put_kv(&single, NAMESPACE, &update_key, seed)
            .map_err(|e| e.to_string())?;

        for (key, expected) in [(&insert_key, None), (&update_key, Some(seed))] {
            verify_cas_round(
                round,
                key,
                || {
                    race_put(|value| {
                        store.put_kv_if_unchanged(&single, NAMESPACE, key, expected, value)
                    })
                },
                || store.get_kv(&read, NAMESPACE, key),
            )?;
        }

        let op_insert_key = format!("op-insert-{round}");
        let op_update_key = format!("op-update-{round}");
        store
            .put_operator_kv(NAMESPACE, &op_update_key, seed)
            .map_err(|e| e.to_string())?;
        for (key, expected) in [(&op_insert_key, None), (&op_update_key, Some(seed))] {
            verify_cas_round(
                round,
                key,
                || {
                    race_put(|value| {
                        store.put_operator_kv_if_unchanged(NAMESPACE, key, expected, value)
                    })
                },
                || store.get_operator_kv(NAMESPACE, key),
            )?;
        }
    }
    Ok(())
}

fn verify_cas_round<R, G>(round: usize, key: &str, run_race: R, get_stored: G) -> Result<(), String>
where
    R: FnOnce() -> Result<Vec<(String, bool)>, String>,
    G: FnOnce() -> Result<Option<String>, grdr_model::CodedError>,
{
    let wins = run_race()?;
    if wins.iter().filter(|(_, won)| *won).count() != 1 {
        return Err(format!(
            "round {round} on `{key}`: expected exactly one winner, got {wins:?}"
        ));
    }
    let stored = get_stored()
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("round {round} on `{key}`: the winner's value is missing"))?;
    let winner = wins
        .iter()
        .find_map(|(value, won)| won.then_some(value.as_str()))
        .ok_or_else(|| "no winner".to_string())?;
    if stored != winner {
        return Err(format!(
            "round {round} on `{key}`: stored `{stored}` is not the winner's `{winner}`"
        ));
    }
    Ok(())
}

fn race_put<F>(put_fn: F) -> Result<Vec<(String, bool)>, String>
where
    F: Fn(&str) -> Result<bool, grdr_model::CodedError> + Sync,
{
    let barrier = Barrier::new(WRITERS);
    thread::scope(|scope| {
        let handles: Vec<_> = (0..WRITERS)
            .map(|writer| {
                let barrier = &barrier;
                let put_ref = &put_fn;
                scope.spawn(move || {
                    let value = format!("{{\"writer\":{writer}}}");
                    barrier.wait();
                    put_ref(&value)
                        .map(|won| (value, won))
                        .map_err(|e| e.to_string())
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .map_err(|_| "a writer thread panicked".to_string())?
            })
            .collect()
    })
}
