//! The five services, the four releases and the lock text of each service.

/// One release of the lab, with the versions that its packages have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Release {
    pub name: &'static str,
    php: &'static str,
    php_modules: &'static str,
    postgresql: &'static str,
}

pub const RELEASES: [Release; 4] = [
    Release {
        name: "debian-13",
        php: "8.4",
        php_modules: "/usr/lib/php/20240924",
        postgresql: "17",
    },
    Release {
        name: "debian-12",
        php: "8.2",
        php_modules: "/usr/lib/php/20220829",
        postgresql: "15",
    },
    Release {
        name: "ubuntu-24.04",
        php: "8.3",
        php_modules: "/usr/lib/php/20230831",
        postgresql: "16",
    },
    Release {
        name: "ubuntu-22.04",
        php: "8.1",
        php_modules: "/usr/lib/php/20210902",
        postgresql: "14",
    },
];

impl Release {
    pub fn named(name: &str) -> Result<Self, String> {
        RELEASES
            .into_iter()
            .find(|r| r.name == name)
            .ok_or_else(|| {
                let names: Vec<_> = RELEASES.iter().map(|r| r.name).collect();
                format!("{name}: no such release, only {}", names.join(", "))
            })
    }

    /// Puts the versions of this release into the placeholders of a text. `machine_type` is the name
    /// that Rust has for it, such as `aarch64`.
    pub fn fill(&self, text: &str, machine_type: &str) -> String {
        text.replace("<php modules>", self.php_modules)
            .replace("<php number>", &self.php.replace('.', ""))
            .replace("<php>", self.php)
            .replace("<machine type>", &format!("{machine_type}-linux-gnu"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Service {
    Nginx,
    Haproxy,
    Php,
    Postgresql,
    Mariadb,
}

impl Service {
    pub const ALL: [Self; 5] = [
        Self::Nginx,
        Self::Haproxy,
        Self::Php,
        Self::Postgresql,
        Self::Mariadb,
    ];

    /// The name of the service in the reviewed list and on the command line.
    pub fn key(self) -> &'static str {
        match self {
            Self::Nginx => "nginx",
            Self::Haproxy => "haproxy",
            Self::Php => "php-fpm",
            Self::Postgresql => "postgresql",
            Self::Mariadb => "mariadb",
        }
    }

    pub fn named(name: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|s| s.key() == name)
            .ok_or_else(|| {
                let names: Vec<_> = Self::ALL.iter().map(|s| s.key()).collect();
                format!("{name}: no such service, only {}", names.join(", "))
            })
    }

    pub fn unit(self, release: &Release) -> String {
        match self {
            Self::Nginx => "nginx.service".to_string(),
            Self::Haproxy => "haproxy.service".to_string(),
            Self::Php => format!("php{}-fpm.service", release.php),
            Self::Postgresql => format!("postgresql@{}-main.service", release.postgresql),
            Self::Mariadb => "mariadb.service".to_string(),
        }
    }

    /// The tracked lock text with its placeholders.
    pub fn lock_text(self) -> &'static str {
        match self {
            Self::Nginx => include_str!("../tests/locks/nginx.conf"),
            Self::Haproxy => include_str!("../tests/locks/haproxy.conf"),
            Self::Php => include_str!("../tests/locks/php-fpm.conf"),
            Self::Postgresql => include_str!("../tests/locks/postgresql.conf"),
            Self::Mariadb => include_str!("../tests/locks/mariadb.conf"),
        }
    }

    /// The locks of MariaDB are for Debian only: the owner decides about Ubuntu later.
    pub fn has_lock_on(self, release: &Release) -> bool {
        self != Self::Mariadb || release.name.starts_with("debian-")
    }
}
