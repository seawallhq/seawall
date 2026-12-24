//! The role of a user of this machine: an operator or an approver, by group.
//!
//! The gateway decides with it what a caller may do, and the page of `seawall web` shows it to the
//! person. Both use this module, so they cannot differ. Which operations a role may run is a matter
//! of the gateway alone and stands in its `main.rs`.

use nix::unistd::{Group, User};

/// The group of the operators, when the gateway gets no other name.
pub const OPERATORS_GROUP: &str = "seawall-operators";
/// The group of the approvers, when the gateway gets no other name.
pub const APPROVERS_GROUP: &str = "seawall-approvers";

/// The role of a user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    Operator,
    Approver,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Role::Operator => "operator",
            Role::Approver => "approver",
        }
    }
}

/// The role from the group memberships: a member of the approvers group is an approver, also
/// when it is in the operators group too.
pub fn role_for(in_operators: bool, in_approvers: bool) -> Option<Role> {
    if in_approvers {
        Some(Role::Approver)
    } else if in_operators {
        Some(Role::Operator)
    } else {
        None
    }
}

/// Whether `user` is in the group `group`: the group is the user's primary group, or the user
/// name is in the group's member list. A group that does not exist has no members.
pub fn in_group(user: &User, group: &str) -> nix::Result<bool> {
    Ok(Group::from_name(group)?.is_some_and(|g| g.gid == user.gid || g.mem.contains(&user.name)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_map_covers_each_pair_of_memberships() {
        assert_eq!(role_for(false, false), None);
        assert_eq!(role_for(true, false), Some(Role::Operator));
        assert_eq!(role_for(false, true), Some(Role::Approver));
        assert_eq!(role_for(true, true), Some(Role::Approver));
    }
}
