//! The checks of `facts_services.rs` with their table.

/// The checks of `services`: the id, the exposure, whether `baseline` has the check, the
/// `units_disable` entry of its `service_disable` step (`None` for a check that gives advice only)
/// and its reads, each the fact and its argument.
pub type ServiceRow = (
    &'static str,
    &'static str,
    bool,
    Option<&'static str>,
    &'static [&'static str],
);

#[rustfmt::skip]
pub const SERVICE_CHECKS: [ServiceRow; 36] = [
    ("package-ftp-client-absent", "initial-access", true, None, &["package_version ftp", "package_version tnftp"]),
    ("package-ldap-client-absent", "hardening", false, None, &["package_version ldap-utils"]),
    ("package-nis-client-absent", "initial-access", true, None, &["package_version nis", "package_version ypbind-mt"]),
    ("package-prelink-absent", "privilege-escalation", true, None, &["package_version prelink"]),
    ("package-rsh-client-absent", "initial-access", true, None, &["package_version rsh-client", "package_version rsh-redone-client"]),
    ("package-talk-absent", "hardening", true, None, &["package_version talk", "package_version ntalk"]),
    ("package-telnet-client-absent", "initial-access", true, None, &["package_version telnet", "package_version inetutils-telnet"]),
    ("service-apport-off", "hardening", true, Some("apport"), &["unit apport.service"]),
    ("service-autofs-off", "hardening", false, Some("autofs"), &["unit autofs.service"]),
    ("service-avahi-off", "initial-access", true, Some("avahi"), &["unit avahi-daemon.service", "unit avahi-daemon.socket"]),
    ("service-bluetooth-off", "initial-access", true, Some("bluetooth"), &["unit bluetooth.service"]),
    ("service-ctrl-alt-del-off", "hardening", true, Some("ctrl-alt-del"), &["unit ctrl-alt-del.target"]),
    ("service-cups-off", "initial-access", true, Some("cups"), &["unit cups.service", "unit cups.socket"]),
    ("service-dhcp-server-off", "initial-access", true, Some("dhcp-server"), &["unit isc-dhcp-server.service", "unit isc-dhcp-server6.service", "unit kea-dhcp4-server.service", "unit kea-dhcp6-server.service"]),
    ("service-dns-server-off", "initial-access", true, Some("dns-server"), &["unit named.service"]),
    ("service-dnsmasq-off", "initial-access", true, Some("dnsmasq"), &["unit dnsmasq.service"]),
    ("service-failed-units", "detection", true, None, &["active_units"]),
    ("service-ftp-server-off", "initial-access", true, Some("ftp-server"), &["unit proftpd.service", "unit proftpd.socket", "unit pure-ftpd.service", "unit vsftpd.service"]),
    ("service-inetd-off", "initial-access", true, Some("inetd"), &["unit inetd.service", "unit inetutils-inetd.service", "unit xinetd.service"]),
    ("service-kdump-off", "hardening", false, Some("kdump"), &["unit kdump-tools.service"]),
    ("service-ldap-server-off", "initial-access", true, Some("ldap-server"), &["unit slapd.service"]),
    ("service-mail-imap-off", "initial-access", true, Some("mail-imap"), &["unit dovecot.service", "unit dovecot.socket"]),
    ("service-mta-local-only", "initial-access", true, None, &["listening_ports"]),
    ("service-nfs-server-off", "initial-access", true, Some("nfs-server"), &["unit nfs-server.service"]),
    ("service-nis-server-off", "initial-access", true, Some("nis-server"), &["unit ypserv.service"]),
    ("service-restart-loop", "detection", false, None, &["active_units"]),
    ("service-rpcbind-off", "initial-access", true, Some("rpcbind"), &["unit rpcbind.service", "unit rpcbind.socket"]),
    ("service-rsync-server-off", "initial-access", true, Some("rsync-server"), &["unit rsync.service"]),
    ("service-samba-off", "initial-access", true, Some("samba"), &["unit smbd.service", "unit nmbd.service", "unit samba-ad-dc.service"]),
    ("service-snmp-off", "initial-access", true, Some("snmp"), &["unit snmpd.service"]),
    ("service-ssh-active", "initial-access", true, None, &["unit ssh.service"]),
    ("service-telnet-server-off", "initial-access", true, Some("telnet-server"), &["unit inetutils-telnetd.socket"]),
    ("service-tftp-server-off", "initial-access", true, Some("tftp-server"), &["unit tftpd-hpa.service"]),
    ("service-web-proxy-off", "initial-access", true, Some("web-proxy"), &["unit squid.service"]),
    ("service-web-server-off", "initial-access", false, Some("web-server"), &["unit apache2.service", "unit nginx.service"]),
    ("service-x-display-manager-off", "initial-access", true, Some("x-display-manager"), &["unit gdm.service", "unit gdm3.service", "unit lightdm.service", "unit sddm.service"]),
];
