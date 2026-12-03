use alloc::{collections::BTreeMap, string::String};

/// Who runs a statement: the role it acts as and the session settings it sets.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Request {
    /// The role the session acts as, as `SET ROLE` names it.
    pub role: String,
    /// The value of each custom setting the session sets.
    pub settings: BTreeMap<String, String>,
}
