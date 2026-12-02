//! Live settings: where the integration reads the `ark_oauth_client` section from, per request.
//!
//! kaira-kg changes its Authority, ClientId, client secret and machine credential at runtime from
//! its Identity provider screen, and keeps syntactically valid placeholders in place while single
//! sign-on is not set up. The .NET host has to re-bind the OpenID Connect handler's options for
//! that (`LiveArkOidcOptionsSetup`); here nothing is captured at startup in the first place. The
//! integration, [`crate::ArkClientCredentials`], [`crate::ArkRegistration`] and
//! [`crate::ArkSetupProbe`] all ask an [`ArkSettingsSource`] for the current section on every use.

use std::sync::Arc;

use arc_swap::ArcSwap;

use crate::auth_config::ArkAuthConfig;

/// Anything that can answer "what are the Ark settings right now?". Implemented for
/// [`ArkLiveSettings`], `Arc<ArcSwap<ArkAuthConfig>>`, a fixed `ArkAuthConfig`, and
/// [`ArkSettingsFn`] around any `Fn() -> Arc<ArkAuthConfig>`, so an application can project its own
/// options type.
pub trait ArkSettingsSource: Send + Sync + 'static {
    fn current(&self) -> Arc<ArkAuthConfig>;
}

/// A swappable settings handle the application owns: clone it into the integration, keep a clone,
/// and [`set`](Self::set) it when an operator saves the Identity provider screen. The next request
/// uses the new values; nothing restarts.
#[derive(Clone, Debug)]
pub struct ArkLiveSettings(Arc<ArcSwap<ArkAuthConfig>>);

impl ArkLiveSettings {
    pub fn new(config: ArkAuthConfig) -> Self {
        Self(Arc::new(ArcSwap::from_pointee(config)))
    }

    /// The current section.
    pub fn get(&self) -> Arc<ArkAuthConfig> {
        self.0.load_full()
    }

    /// Replaces the section. Requests already under way finish with the copy they started with.
    pub fn set(&self, config: ArkAuthConfig) {
        self.0.store(Arc::new(config));
    }

    /// Changes the section in place: `settings.update(|c| c.client_id = "kg-host".into())`.
    pub fn update(&self, change: impl Fn(&mut ArkAuthConfig)) {
        self.0.rcu(|current| {
            let mut next = ArkAuthConfig::clone(current);
            change(&mut next);
            next
        });
    }

    /// The `ArcSwap` underneath, for an application that wants to share it directly.
    pub fn handle(&self) -> Arc<ArcSwap<ArkAuthConfig>> {
        self.0.clone()
    }
}

impl ArkSettingsSource for ArkLiveSettings {
    fn current(&self) -> Arc<ArkAuthConfig> {
        self.get()
    }
}

impl ArkSettingsSource for Arc<ArcSwap<ArkAuthConfig>> {
    fn current(&self) -> Arc<ArkAuthConfig> {
        self.load_full()
    }
}

impl ArkSettingsSource for ArkAuthConfig {
    fn current(&self) -> Arc<ArkAuthConfig> {
        Arc::new(self.clone())
    }
}

impl ArkSettingsSource for Arc<ArkAuthConfig> {
    fn current(&self) -> Arc<ArkAuthConfig> {
        self.clone()
    }
}

impl ArkSettingsSource for Arc<dyn ArkSettingsSource> {
    fn current(&self) -> Arc<ArkAuthConfig> {
        self.as_ref().current()
    }
}

/// A closure as a settings source, for an application that projects its own options type:
/// `ArkSettingsFn(move || Arc::new(app_options.load().ark.clone()))`.
pub struct ArkSettingsFn<F>(pub F);

impl<F> std::fmt::Debug for ArkSettingsFn<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ArkSettingsFn")
    }
}

impl<F> ArkSettingsSource for ArkSettingsFn<F>
where
    F: Fn() -> Arc<ArkAuthConfig> + Send + Sync + 'static,
{
    fn current(&self) -> Arc<ArkAuthConfig> {
        (self.0)()
    }
}

/// A shared, type-erased settings source.
pub type SharedSettings = Arc<dyn ArkSettingsSource>;

/// Turns any source into a [`SharedSettings`].
pub fn shared_settings(source: impl ArkSettingsSource) -> SharedSettings {
    Arc::new(source)
}
