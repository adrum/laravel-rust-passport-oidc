//! Identity Assertion JWT Authorization Grants (ID-JAGs,
//! draft-ietf-oauth-identity-assertion-authz-grant), the assertions enterprise-managed
//! authorization trades between authorization servers, as MCP does: issuing them through a token
//! exchange ([RFC 8693](https://datatracker.ietf.org/doc/html/rfc8693)).

mod issue;

pub(crate) use issue::exchange;
pub use issue::{IdJagDecision, IdJagGrant, IdJagIssued, IdJagPolicy, IdJagRequest};

/// The `requested_token_type` of an ID-JAG, and the `issued_token_type` of the answer.
pub const TOKEN_TYPE_ID_JAG: &str = "urn:ietf:params:oauth:token-type:id-jag";

/// The `subject_token_type` of an ID token.
pub const TOKEN_TYPE_ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";

/// The `typ` of an ID-JAG's header.
pub const ID_JAG_TYPE: &str = "oauth-id-jag+jwt";
