//! User authentication and authorization for the HTTP server.

pub use self::authorizer::{AuthInfo, Authorizer, LoggedInUser};
pub use self::permission::{
    AdminPermission, BasicPermission, CaPermission,
    AdminPermissionSet, BasicPermissionSet, CaPermissionSet,
    ConfPermission, Permission,
};
pub use self::roles::{Role, RoleMap};

pub mod providers;

mod authorizer;
#[cfg(feature = "multi-user")] mod crypt;
mod permission;
mod roles;
#[cfg(feature = "multi-user")] mod session;

