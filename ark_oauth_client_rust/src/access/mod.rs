//! Account switching on a shared browser, and the access-denied page that makes it recoverable.
//!
//! Mirrors the `Access/` folder of the .NET client and `access/` of the Python one: the options,
//! the entitlement gate, the encrypted denial cookie, the built-in page and the guards its two POST
//! endpoints need — and the relay page a form-post callback gets when it arrives without its
//! cookie. The endpoints are served by the `axum` integration.

pub mod denied_page;
pub mod endpoints;
pub mod form_post;
pub mod gate;
pub mod options;
pub mod state;

pub use denied_page::{ArkAccessDeniedPage, ArkSignOutPage};
pub use endpoints::{check_same_origin, is_cross_site, local_or_default, read_field};
pub use form_post::ArkFormPostRelay;
pub use gate::ArkAccessGate;
pub use options::{
    ArkAccessDeniedContext, ArkAccessDeniedHandler, ArkAccessDeniedReasons,
    ArkAccessEvaluationContext, ArkAccountSwitchOptions, ArkChallengeProperties, ArkClientEvents,
    ArkDeniedAccount, ArkEvaluateAccessHandler, ArkItems, ArkRequestInfo, ArkResponse, BoxFuture,
};
pub use state::ArkAccessDeniedState;
