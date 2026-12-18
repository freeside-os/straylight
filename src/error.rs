use std::fmt;

#[derive(Debug, Clone)]
pub enum StraylightError {
    Unauthorized(String),
    SyncInProgress(String),
    Network(String),
    Integrity(String),
    InvalidInput(String),
    TransactionFailed(String),
    IncompatibleProtocol(String),
}

impl StraylightError {
    pub fn varlink_error_code(&self) -> &'static str {
        match self {
            Self::Unauthorized(_) => "org.freeside.straylight.Unauthorized",
            Self::SyncInProgress(_) => "org.freeside.straylight.SyncInProgress",
            Self::Network(_) => "org.freeside.straylight.NetworkError",
            Self::Integrity(_) => "org.freeside.straylight.IntegrityError",
            Self::InvalidInput(_) => "org.varlink.service.InvalidParameter",
            Self::TransactionFailed(_) => "org.freeside.straylight.TransactionFailed",
            Self::IncompatibleProtocol(_) => "org.freeside.straylight.IncompatibleProtocol",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Unauthorized(m)
            | Self::SyncInProgress(m)
            | Self::Network(m)
            | Self::Integrity(m)
            | Self::InvalidInput(m)
            | Self::TransactionFailed(m)
            | Self::IncompatibleProtocol(m) => m,
        }
    }
}

impl fmt::Display for StraylightError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for StraylightError {}

impl From<String> for StraylightError {
    fn from(s: String) -> Self {
        Self::TransactionFailed(s)
    }
}

impl From<StraylightError> for String {
    fn from(e: StraylightError) -> Self {
        e.message().to_string()
    }
}
