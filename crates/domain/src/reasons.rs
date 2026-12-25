//! The reasons that domain assessment writes when something did not happen.
//!
//! A closed list: docs/designs/domain_assessment.md, "Reasons", gives each name, where it is
//! written and what it means.

use std::fmt;

/// Why a request was refused or a check has no result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The stop state is set, or a stop ended the run.
    Stopped,
    /// Another run of domains is in progress or waits.
    RunInProgress,
    /// A daily run already waits for the run in progress.
    ChainQueued,
    /// The scope file does not load.
    ScopeFileInvalid,
    /// The scope file does not hold the domain.
    NotInScope,
    /// The scope file holds no domain.
    NoDomain,
    /// The domain has no proof token.
    NoToken,
    /// The proof check of the run found no proof.
    NotProved,
    /// The domain is lapsed.
    ProofLapsed,
    /// The domain has a proof token already.
    DomainExists,
    /// The lookup service did not answer on its socket in time.
    LookupUnavailable,
    /// The response of the lookup service failed the second parse.
    LookupBadOutput,
    /// A decision other than an authorisation for a domain that has no signed state.
    NoAuthorisation,
    /// A term of an authorisation is out of its form, or its last day is out of bounds.
    BadTerms,
    /// The range to confirm is not a declared range of the authorisation.
    NotDeclared,
    /// A host to confirm has no address.
    NoAddress,
    /// The host or range to unconfirm is not confirmed.
    NotConfirmed,
    /// The reason of an override or an exception is out of its form.
    BadReason,
    /// The port has no exception to remove.
    NoException,
    /// The request line of the probe is out of its form.
    BadRequest,
    /// The probe has no active outside check of this id.
    UnknownCheck,
    /// The installed allowlist is missing or does not parse.
    AllowlistInvalid,
    /// The limits file of the probe is missing or invalid.
    LimitsInvalid,
    /// The egress file of the probe is missing or invalid.
    EgressInvalid,
    /// The nuclei binary or a template is not the one of the reviewed set.
    NucleiMismatch,
    /// Every session slot is taken, or another session tests one of the addresses.
    Busy,
    /// The built-in provider list is too old.
    ProviderListStale,
    /// The allowlist does not hold the domain.
    DomainNotAllowed,
    /// The approvers file of the probe is missing or invalid.
    ApproversFileInvalid,
    /// The section of the domain has no signature or no key id.
    AllowlistUnsigned,
    /// The state is out of its form or names another domain.
    AllowlistMalformed,
    /// The key of the signature is not enrolled on the probe.
    AllowlistKeyUnknown,
    /// The signature does not hold over the state.
    AllowlistSignatureInvalid,
    /// The state was signed for another probe.
    AllowlistOtherProbe,
    /// The probe has seen a newer state of the domain, or another one with the same `seq`.
    AllowlistReplayed,
    /// The authorisation has ended.
    AllowlistExpired,
    /// The authorisation is revoked.
    AllowlistRevoked,
    /// The host is not under the domain, or is not the one host of a file proof.
    HostNotAllowed,
    /// The address is in a reserved block.
    AddressReserved,
    /// The address belongs to a provider and has no override.
    AddressThirdParty,
    /// No approver confirmed the address for the host.
    AddressNotAllowed,
    /// The check is not one of those that a file proof allows.
    CheckNotAllowed,
    /// The probe does not know the address that its traffic leaves from.
    EgressUnknown,
    /// The probe's address is not one that the authorisation names.
    ProbeAddressMismatch,
    /// The probe did not find the proof of the domain itself.
    ProbeNotProved,
    /// The domain has no SPF record.
    NoSpf,
    /// The domain has no DMARC record.
    NoDmarc,
    /// No DKIM selector that was read holds a key.
    NoSelector,
    /// The domain takes no mail.
    NoMx,
    /// The host is not an alias.
    NoCname,
    /// The time of the domain in the run ended before the answer.
    TimeLimit,
    /// No server replied in time.
    Timeout,
    /// A reply did not parse.
    Malformed,
    /// A limit ended the lookup, or cut its answer.
    Limit,
    /// No server gave a usable answer.
    Servfail,
    /// Two name servers of the domain gave different answers.
    ServersDisagree,
    /// There is no answer for a name or a record type that the check needs.
    NoAnswer,
}

impl Reason {
    /// Every reason of the list.
    pub const ALL: [Reason; 57] = [
        Reason::Stopped,
        Reason::RunInProgress,
        Reason::ChainQueued,
        Reason::ScopeFileInvalid,
        Reason::NotInScope,
        Reason::NoDomain,
        Reason::NoToken,
        Reason::NotProved,
        Reason::ProofLapsed,
        Reason::DomainExists,
        Reason::LookupUnavailable,
        Reason::LookupBadOutput,
        Reason::NoAuthorisation,
        Reason::BadTerms,
        Reason::NotDeclared,
        Reason::NoAddress,
        Reason::NotConfirmed,
        Reason::BadReason,
        Reason::NoException,
        Reason::BadRequest,
        Reason::UnknownCheck,
        Reason::AllowlistInvalid,
        Reason::LimitsInvalid,
        Reason::EgressInvalid,
        Reason::NucleiMismatch,
        Reason::Busy,
        Reason::ProviderListStale,
        Reason::DomainNotAllowed,
        Reason::ApproversFileInvalid,
        Reason::AllowlistUnsigned,
        Reason::AllowlistMalformed,
        Reason::AllowlistKeyUnknown,
        Reason::AllowlistSignatureInvalid,
        Reason::AllowlistOtherProbe,
        Reason::AllowlistReplayed,
        Reason::AllowlistExpired,
        Reason::AllowlistRevoked,
        Reason::HostNotAllowed,
        Reason::AddressReserved,
        Reason::AddressThirdParty,
        Reason::AddressNotAllowed,
        Reason::CheckNotAllowed,
        Reason::EgressUnknown,
        Reason::ProbeAddressMismatch,
        Reason::ProbeNotProved,
        Reason::NoSpf,
        Reason::NoDmarc,
        Reason::NoSelector,
        Reason::NoMx,
        Reason::NoCname,
        Reason::TimeLimit,
        Reason::Timeout,
        Reason::Malformed,
        Reason::Limit,
        Reason::Servfail,
        Reason::ServersDisagree,
        Reason::NoAnswer,
    ];

    /// The name that a record line and a response carry.
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Stopped => "stopped",
            Reason::RunInProgress => "run_in_progress",
            Reason::ChainQueued => "chain_queued",
            Reason::ScopeFileInvalid => "scope_file_invalid",
            Reason::NotInScope => "not_in_scope",
            Reason::NoDomain => "no_domain",
            Reason::NoToken => "no_token",
            Reason::NotProved => "not_proved",
            Reason::ProofLapsed => "proof_lapsed",
            Reason::DomainExists => "domain_exists",
            Reason::LookupUnavailable => "lookup_unavailable",
            Reason::LookupBadOutput => "lookup_bad_output",
            Reason::NoAuthorisation => "no_authorisation",
            Reason::BadTerms => "bad_terms",
            Reason::NotDeclared => "not_declared",
            Reason::NoAddress => "no_address",
            Reason::NotConfirmed => "not_confirmed",
            Reason::BadReason => "bad_reason",
            Reason::NoException => "no_exception",
            Reason::BadRequest => "bad_request",
            Reason::UnknownCheck => "unknown_check",
            Reason::AllowlistInvalid => "allowlist_invalid",
            Reason::LimitsInvalid => "limits_invalid",
            Reason::EgressInvalid => "egress_invalid",
            Reason::NucleiMismatch => "nuclei_mismatch",
            Reason::Busy => "busy",
            Reason::ProviderListStale => "provider_list_stale",
            Reason::DomainNotAllowed => "domain_not_allowed",
            Reason::ApproversFileInvalid => "approvers_file_invalid",
            Reason::AllowlistUnsigned => "allowlist_unsigned",
            Reason::AllowlistMalformed => "allowlist_malformed",
            Reason::AllowlistKeyUnknown => "allowlist_key_unknown",
            Reason::AllowlistSignatureInvalid => "allowlist_signature_invalid",
            Reason::AllowlistOtherProbe => "allowlist_other_probe",
            Reason::AllowlistReplayed => "allowlist_replayed",
            Reason::AllowlistExpired => "allowlist_expired",
            Reason::AllowlistRevoked => "allowlist_revoked",
            Reason::HostNotAllowed => "host_not_allowed",
            Reason::AddressReserved => "address_reserved",
            Reason::AddressThirdParty => "address_third_party",
            Reason::AddressNotAllowed => "address_not_allowed",
            Reason::CheckNotAllowed => "check_not_allowed",
            Reason::EgressUnknown => "egress_unknown",
            Reason::ProbeAddressMismatch => "probe_address_mismatch",
            Reason::ProbeNotProved => "probe_not_proved",
            Reason::NoSpf => "no_spf",
            Reason::NoDmarc => "no_dmarc",
            Reason::NoSelector => "no_selector",
            Reason::NoMx => "no_mx",
            Reason::NoCname => "no_cname",
            Reason::TimeLimit => "time_limit",
            Reason::Timeout => "timeout",
            Reason::Malformed => "malformed",
            Reason::Limit => "limit",
            Reason::Servfail => "servfail",
            Reason::ServersDisagree => "servers_disagree",
            Reason::NoAnswer => "no_answer",
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_is_in_the_table_of_the_spec() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/designs/domain_assessment.md"
        );
        let spec = std::fs::read_to_string(path).expect("the spec");
        let (_, section) = spec.split_once("\n### Reasons\n").expect("the section");
        let (section, _) = section.split_once("\n### ").expect("the next section");
        let names: Vec<&str> = section
            .lines()
            .filter_map(|line| line.strip_prefix("| `")?.split(" | ").next())
            .flat_map(|cell| cell.split(", "))
            .map(|name| name.trim_matches('`'))
            .collect();
        for reason in Reason::ALL {
            assert!(names.contains(&reason.as_str()), "{reason}");
        }
    }
}
