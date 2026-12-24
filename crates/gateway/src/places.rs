//! The places of the connections, so that the connections of one group of users never keep out
//! those of another.
//!
//! A connection first gets a lookup place, until the gateway knows the role of its user. The lookup
//! can take long, so these places are split too: by the role that the last lookup of the user gave.
//! With the role, the connection gets an ordinary place of its role. When there is none, a user with
//! a role gets a stop place, on which the gateway takes one `stop` and nothing else. No group uses a
//! free place of another one, because nothing can take a place back.
//!
//! The last role decides only which lookup places a connection uses. It never decides what the user
//! may do.
//!
//! This file holds no socket and no thread: `main.rs` accepts the connections and looks up the roles.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::Role;

/// What a connection does on its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// It waits for the role of its user.
    Lookup,
    /// The gateway serves its requests.
    Ordinary,
    /// The gateway takes one `stop` from it.
    Stop,
}

/// The places of one kind for the users with one role, or for all users without a role.
type Group = (Kind, Option<Role>);

/// The number of places of a group. All ordinary places and stop places together are 64, and all
/// lookup places 80, so local users cannot use up the threads or the file descriptors of the gateway.
const fn places_of((kind, role): Group) -> usize {
    match (kind, role) {
        (Kind::Lookup, None) => 40,
        (Kind::Lookup, Some(_)) => 20,
        (Kind::Ordinary, None) => 8,
        (Kind::Ordinary, Some(_)) => 24,
        (Kind::Stop, None) => 0,
        (Kind::Stop, Some(_)) => 4,
    }
}

/// The most places of a kind for one user. A user can wait for the role on as many connections as it
/// can have afterwards.
const fn places_of_user(kind: Kind) -> usize {
    match kind {
        Kind::Lookup => 5,
        Kind::Ordinary => 4,
        Kind::Stop => 1,
    }
}

#[derive(Default)]
struct Table {
    taken: HashMap<Group, usize>,
    by_user: HashMap<(Kind, u32), usize>,
    /// The last role of the users who had one (`set_last_role`).
    last_roles: HashMap<u32, Role>,
}

impl Table {
    /// Takes a place of the group for the user, when the group and the user have one left.
    fn take(&mut self, group: Group, uid: u32) -> bool {
        let taken = self.taken.get(&group).copied().unwrap_or(0);
        let mine = self.by_user.get(&(group.0, uid)).copied().unwrap_or(0);
        if taken >= places_of(group) || mine >= places_of_user(group.0) {
            return false;
        }
        self.taken.insert(group, taken + 1);
        self.by_user.insert((group.0, uid), mine + 1);
        true
    }

    /// Keeps what a lookup gave as the last role of the user. After an error of the lookup, the role
    /// is not certain. Then an entry that is there stays, and without one, the role that was read is
    /// better than none.
    fn set_last_role(&mut self, uid: u32, role: Option<Role>, certain: bool) {
        match role {
            Some(role) if certain => {
                self.last_roles.insert(uid, role);
            }
            Some(role) => {
                self.last_roles.entry(uid).or_insert(role);
            }
            None if certain => {
                self.last_roles.remove(&uid);
            }
            None => {}
        }
    }

    fn give_back(&mut self, group: Group, uid: u32) {
        if let Some(taken) = self.taken.get_mut(&group) {
            *taken -= 1;
        }
        if let Some(mine) = self.by_user.get_mut(&(group.0, uid)) {
            *mine -= 1;
            if *mine == 0 {
                self.by_user.remove(&(group.0, uid));
            }
        }
    }
}

/// The places that all connections share.
#[derive(Clone, Default)]
pub struct Places(Arc<Mutex<Table>>);

impl Places {
    /// Takes a lookup place for a new connection of the user. Without a free one, the error is the
    /// last role of the user, or `None` for a user who is not known to have one.
    pub fn arrive(&self, uid: u32) -> Result<Place, Option<Role>> {
        let mut table = self.lock();
        let last = table.last_roles.get(&uid).copied();
        let group = (Kind::Lookup, last);
        if !table.take(group, uid) {
            return Err(last);
        }
        Ok(Place {
            places: self.clone(),
            uid,
            group,
        })
    }

    /// Enters the role of a user who has no connection yet. A role that is not certain changes no
    /// entry that is there.
    pub fn enter(&self, uid: u32, role: Role, certain: bool) {
        self.lock().set_last_role(uid, Some(role), certain);
    }

    /// The lock of the table. No step leaves the table half changed, so a poisoned lock is taken all
    /// the same.
    fn lock(&self) -> MutexGuard<'_, Table> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The number of places of the group that are taken.
    #[cfg(test)]
    pub fn taken(&self, kind: Kind, role: Option<Role>) -> usize {
        self.lock().taken.get(&(kind, role)).copied().unwrap_or(0)
    }

    #[cfg(test)]
    pub fn last_role(&self, uid: u32) -> Option<Role> {
        self.lock().last_roles.get(&uid).copied()
    }
}

/// The place of one connection. Dropping it, also in a panic, gives it back to its group.
pub struct Place {
    places: Places,
    uid: u32,
    group: Group,
}

impl Place {
    /// Changes the lookup place into an ordinary place of this role, or into a stop place when there
    /// is none. With neither, the lookup place goes back. The role also becomes the last one of the
    /// user, but after an error of the lookup it is not certain and changes no entry that is there.
    pub fn with_role(mut self, role: Option<Role>, certain: bool) -> Option<Place> {
        let places = self.places.clone();
        let mut table = places.lock();
        table.set_last_role(self.uid, role, certain);
        let found = [Kind::Ordinary, Kind::Stop]
            .into_iter()
            .map(|kind| (kind, role))
            .find(|group| table.take(*group, self.uid));
        if let Some(group) = found {
            table.give_back(self.group, self.uid);
            self.group = group;
        }
        // Without a new place, the drop of `self` takes the lock again.
        drop(table);
        found.map(|_| self)
    }

    /// Whether the gateway takes only a `stop` on this place.
    pub fn is_stop(&self) -> bool {
        self.group.0 == Kind::Stop
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.places.lock().give_back(self.group, self.uid);
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{self, AssertUnwindSafe};

    use super::*;

    const OPERATOR: Option<Role> = Some(Role::Operator);
    const APPROVER: Option<Role> = Some(Role::Approver);
    const GROUPS: [Option<Role>; 3] = [None, OPERATOR, APPROVER];

    /// A connection of the user after its lookup.
    fn connect(places: &Places, uid: u32, role: Option<Role>) -> Option<Place> {
        places.arrive(uid).ok()?.with_role(role, true)
    }

    /// Connects users from `first` on, one connection each, until one gets no ordinary place.
    fn fill(places: &Places, first: u32, role: Option<Role>) -> Vec<Place> {
        (first..)
            .map_while(|uid| connect(places, uid, role).filter(|place| !place.is_stop()))
            .collect()
    }

    /// The taken places of every group, ordinary and stop places first.
    fn all_taken(places: &Places) -> Vec<usize> {
        [Kind::Ordinary, Kind::Stop, Kind::Lookup]
            .into_iter()
            .flat_map(|kind| GROUPS.map(|role| places.taken(kind, role)))
            .collect()
    }

    #[test]
    fn one_user_has_four_places_and_a_stop_place() {
        for role in [OPERATOR, APPROVER] {
            let places = Places::default();
            let mut mine: Vec<Place> = (0..4).map(|_| connect(&places, 1, role).unwrap()).collect();
            assert!(mine.iter().all(|place| !place.is_stop()));
            let stop = connect(&places, 1, role).unwrap();
            assert!(stop.is_stop());
            assert!(connect(&places, 1, role).is_none(), "a second stop place");
            assert!(!connect(&places, 2, role).unwrap().is_stop());
            mine.pop();
            assert!(!connect(&places, 1, role).unwrap().is_stop());
            drop((mine, stop));
            assert_eq!(all_taken(&places), [0; 9]);
            assert!(places.lock().by_user.is_empty());
        }
    }

    #[test]
    fn a_user_without_a_role_has_four_places_and_no_stop_place() {
        let places = Places::default();
        let mine: Vec<Place> = (0..4).map(|_| connect(&places, 1, None).unwrap()).collect();
        assert!(connect(&places, 1, None).is_none());
        assert_eq!(all_taken(&places), [4, 0, 0, 0, 0, 0, 0, 0, 0]);
        drop(mine);
        assert!(connect(&places, 1, None).is_some());
    }

    #[test]
    fn a_full_group_leaves_the_others_their_places() {
        for full in GROUPS {
            let places = Places::default();
            let mut held = fill(&places, 1_000, full);
            for (i, role) in (2..).zip(GROUPS) {
                if role != full {
                    held.extend(fill(&places, i * 1_000, role));
                }
            }
            assert_eq!(all_taken(&places)[..3], [8, 24, 24], "{full:?} first");
            assert!(connect(&places, 9_000, None).is_none());
            for (first, role) in [(5_000, OPERATOR), (6_000, APPROVER)] {
                for uid in first..first + 4 {
                    let place = connect(&places, uid, role).unwrap();
                    assert!(place.is_stop());
                    held.push(place);
                }
                assert!(
                    connect(&places, first + 4, role).is_none(),
                    "a fifth stop place"
                );
            }
            assert_eq!(all_taken(&places), [8, 24, 24, 0, 4, 4, 0, 0, 0]);
            assert_eq!(held.len(), 64);
            drop(held);
            assert_eq!(all_taken(&places), [0; 9]);
        }
    }

    #[test]
    fn a_panic_gives_the_place_back() {
        let places = Places::default();
        let place = connect(&places, 1, OPERATOR).unwrap();
        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            let _place = place;
            let _table = places.lock();
            panic!("poison the lock for the test");
        }));
        assert!(result.is_err());
        assert!(places.0.is_poisoned());
        assert_eq!(all_taken(&places), [0; 9]);
        assert!(connect(&places, 1, OPERATOR).is_some());
    }

    #[test]
    fn a_place_goes_back_to_its_group_after_a_change_of_the_role() {
        let places = Places::default();
        let old = connect(&places, 1, OPERATOR).unwrap();
        let waiting = places.arrive(1).unwrap();
        let new = connect(&places, 1, APPROVER).unwrap();
        assert_eq!(all_taken(&places), [0, 1, 1, 0, 0, 0, 0, 1, 0]);
        drop(old);
        assert_eq!(all_taken(&places), [0, 0, 1, 0, 0, 0, 0, 1, 0]);
        drop(waiting);
        drop(new);
        assert_eq!(all_taken(&places), [0; 9]);
    }

    #[test]
    fn lookup_places_follow_the_last_role() {
        let places = Places::default();
        for uid in 0..5 {
            places.enter(1_000 + uid, Role::Operator, true);
            places.enter(2_000 + uid, Role::Approver, true);
        }
        for (first, last, count) in [(0, None, 40), (1_000, OPERATOR, 20), (2_000, APPROVER, 20)] {
            let one: Vec<Place> = (0..5).map(|_| places.arrive(first).unwrap()).collect();
            assert_eq!(
                places.arrive(first).err(),
                Some(last),
                "a sixth for one user"
            );
            drop(one);
            let held: Vec<Place> = (first..first + 8)
                .filter(|uid| last.is_none() || uid - first < 4)
                .flat_map(|uid| (0..5).map(move |_| uid))
                .map(|uid| places.arrive(uid).unwrap())
                .collect();
            assert_eq!(held.len(), count);
            let next = if last.is_none() { first + 8 } else { first + 4 };
            assert_eq!(places.arrive(next).err(), Some(last), "a full group");
            for other in [500, 1_004, 2_004] {
                assert_eq!(
                    places.arrive(other).is_ok(),
                    places.last_role(other) != last
                );
            }
        }
        assert_eq!(all_taken(&places), [0; 9]);
    }

    #[test]
    fn each_lookup_sets_the_last_role() {
        let places = Places::default();
        drop(connect(&places, 1, None));
        assert_eq!(places.last_role(1), None);
        for role in [OPERATOR, APPROVER, None] {
            drop(connect(&places, 1, role));
            assert_eq!(places.last_role(1), role);
            let place = places.arrive(1).unwrap();
            assert_eq!(place.group, (Kind::Lookup, role));
        }
        assert!(places.lock().last_roles.is_empty());

        // A connection that gets no place sets it too.
        places.enter(1, Role::Operator, true);
        let held = fill(&places, 100, None);
        assert!(connect(&places, 1, None).is_none());
        assert_eq!(places.last_role(1), None);
        drop(held);
    }

    #[test]
    fn a_failed_lookup_changes_no_last_role_and_enters_a_missing_one() {
        for last in GROUPS {
            for role in GROUPS {
                let places = Places::default();
                if let Some(role) = last {
                    places.enter(1, role, true);
                }
                let place = places.arrive(1).unwrap().with_role(role, false).unwrap();
                assert_eq!(place.group, (Kind::Ordinary, role));
                assert_eq!(places.last_role(1), last.or(role), "{last:?} {role:?}");
            }
        }
    }
}
