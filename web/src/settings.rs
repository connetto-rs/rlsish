//! The deployment the settings sidebar edits, and the deployment it builds.

use serde::Deserialize;
use sql_traits::prelude::{Deployment, JsonField, SessionSetting, SettingPresence, SettingValue};

/// The request settings of the forms examples, as `tests/forms/judged.rs` declares them.
pub const SETTINGS: &str = r#"[
  {
    "key": "app.user_id",
    "value": {"caller": "text"},
    "presence": "may_be_unset"
  },
  {
    "key": "app.orgs",
    "value": {"set": {"element": "int", "packing": {"delimited": ","}}},
    "presence": "may_be_unset"
  }
]"#;

/// Everything about the deployment besides the schema, as the sidebar holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The role the application logs in as.
    pub login_role: String,
    /// The roles a request may act as, separated by commas.
    pub acting_roles: String,
    /// JSON list of request setting declarations, blank for none.
    pub settings: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            login_role: "app".to_owned(),
            acting_roles: "app".to_owned(),
            settings: SETTINGS.to_owned(),
        }
    }
}

/// One request setting as the JSON editor declares it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Declared {
    key: String,
    value: Option<SettingValue>,
    fields: Option<Vec<Field>>,
    #[serde(default = "always")]
    presence: SettingPresence,
}

/// One field of a JSON setting.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Field {
    path: Vec<String>,
    value: SettingValue,
}

fn always() -> SettingPresence {
    SettingPresence::Always
}

/// A deployment the settings describe, with the names of its request
/// settings in declaration order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    pub deployment: Deployment,
    pub acting_roles: Vec<String>,
    pub settings: Vec<String>,
}

impl Settings {
    /// The deployment these settings describe.
    ///
    /// # Errors
    ///
    /// Returns a message naming the first setting that does not read.
    pub fn deployment(&self) -> Result<Built, String> {
        let declared: Vec<Declared> = if self.settings.trim().is_empty() {
            Vec::new()
        } else {
            serde_json::from_str(&self.settings)
                .map_err(|error| format!("reading the request settings: {error}"))?
        };
        let mut names = Vec::with_capacity(declared.len());
        let mut settings = Vec::with_capacity(declared.len());
        for Declared {
            key,
            value,
            fields,
            presence,
        } in declared
        {
            let setting = match (value, fields) {
                (Some(value), None) => SessionSetting::value(key.as_str(), value),
                (None, Some(fields)) => fields
                    .into_iter()
                    .map(|Field { path, value }| JsonField::new(path, value))
                    .collect::<Result<Vec<_>, _>>()
                    .and_then(|fields| SessionSetting::json(key.as_str(), fields)),
                _ => {
                    return Err(format!(
                        "reading request setting `{key}`: it needs either `value` or `fields`"
                    ));
                }
            }
            .map_err(|error| format!("reading request setting `{key}`: {error}"))?;
            settings.push(match presence {
                SettingPresence::MayBeUnset => setting.may_be_unset(),
                SettingPresence::Always => setting,
            });
            names.push(key);
        }
        let acting_roles: Vec<String> = self
            .acting_roles
            .split(',')
            .map(str::trim)
            .filter(|role| !role.is_empty())
            .map(str::to_owned)
            .collect();
        let deployment = Deployment::new(self.login_role.trim(), acting_roles.clone(), settings)
            .map_err(|error| format!("reading the deployment: {error}"))?;
        Ok(Built {
            deployment,
            acting_roles,
            settings: names,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Settings;

    #[test]
    fn the_default_settings_declare_the_forms_deployment() {
        let built = Settings::default().deployment().expect("the defaults read");
        assert_eq!(built.settings, ["app.user_id", "app.orgs"]);
        assert_eq!(built.acting_roles, ["app"]);
    }

    #[test]
    fn a_json_setting_declares_its_fields() {
        let settings = Settings {
            settings: r#"[{"key": "request.jwt.claims", "fields": [{"path": ["sub"], "value": {"caller": "uuid"}}]}]"#
                .to_owned(),
            ..Settings::default()
        };
        assert_eq!(
            settings.deployment().expect("the setting reads").settings,
            ["request.jwt.claims"]
        );
    }

    #[test]
    fn each_malformed_setting_is_named_in_the_error() {
        let cases = [
            ("request settings", "[{"),
            ("`app.x`", r#"[{"key": "app.x"}]"#),
            (
                "`app.x`",
                r#"[{"key": "app.x", "value": {"set": {"element": "int", "packing": {"delimited": ""}}}}]"#,
            ),
            (
                "request settings",
                r#"[{"key": "app.x", "value": {"caller": "no such type"}}]"#,
            ),
        ];
        for (named, settings) in cases {
            let error = Settings {
                settings: settings.to_owned(),
                ..Settings::default()
            }
            .deployment()
            .expect_err(settings);
            assert!(error.contains(named), "{settings}: {error}");
        }
    }

    #[test]
    fn a_deployment_acting_as_no_role_is_refused() {
        let settings = Settings {
            acting_roles: " , ".to_owned(),
            ..Settings::default()
        };
        assert!(settings.deployment().is_err());
    }
}
