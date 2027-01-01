//! Account deletion (decision 0177) on the in-memory store. `tests/pg.rs` runs
//! the same scenarios on PostgreSQL.

use tacenta_accounts::{AccountStore, Accounts, split_handle};

#[path = "common/deletion.rs"]
mod scenarios;

macro_rules! on_the_memory_store {
    ($($scenario:ident,)*) => {$(
        #[tokio::test]
        async fn $scenario() {
            scenarios::$scenario(&AccountStore::memory(Accounts::new())).await;
        }
    )*};
}

on_the_memory_store! {
    a_deleted_user_is_gone_and_the_name_is_retired,
    only_a_due_request_that_nobody_stopped_deletes,
    asking_again_keeps_the_first_day_until_it_is_stopped,
    opening_the_app_stops_a_request_until_the_notice_is_shown,
    a_connection_counts_until_the_app_says_it_is_opened,
    postponing_gives_every_waiting_request_its_full_wait,
    a_refused_request_says_nothing_about_what_was_wrong,
    a_tenant_is_found_by_its_username,
    hashes_are_added_only_to_a_retired_name,
    asking_where_a_request_stands_changes_nothing,
}

#[test]
fn a_handle_splits_into_its_two_parts_or_not_at_all() {
    assert_eq!(split_handle("acme/alice"), Some(("acme", "alice")));
    for not_one in ["", "/", "alice", "acme/", "/alice", "acme/al/ice"] {
        assert_eq!(split_handle(not_one), None, "{not_one:?}");
    }
}
