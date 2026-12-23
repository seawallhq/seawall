//! The cases of `account_state`, `accounts` and `groups`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

const NAME: &str = "the account name is not valid";

pub fn cases() -> Vec<FactCases> {
    let mut account_state = FactCases::new(
        Fact::AccountState,
        Counts {
            refused: 14,
            accepted: 8,
            refused_in_batch: 12,
            unknown_ids: 0,
        },
    );
    let count = "account_state takes one account name";
    account_state.refuse(&[], count);
    account_state.refuse(&["admin", "extra"], count);
    account_state.refuse(&["Admin"], NAME);
    account_state.refuse_metas(&["admin"], 0, NAME);
    for name in protocol::tables::ACCOUNTS {
        account_state.accept(&[name]);
    }
    account_state.accept(&["root"]);

    let mut accounts = FactCases::new(
        Fact::Accounts,
        Counts {
            refused: 1,
            accepted: 1,
            refused_in_batch: 1,
            unknown_ids: 0,
        },
    );
    accounts.refuse(&["extra"], "accounts takes no argument");
    accounts.accept(&[]);

    let mut groups = FactCases::new(
        Fact::Groups,
        Counts {
            refused: 1,
            accepted: 1,
            refused_in_batch: 1,
            unknown_ids: 0,
        },
    );
    groups.refuse(&["extra"], "groups takes no argument");
    groups.accept(&[]);
    vec![account_state, accounts, groups]
}
