//! Roles and related types.
//!
//! This is a private module. Its public items are re-exported by the parent.

use std::collections::HashMap;
use std::sync::Arc;
use rpki::ca::idexchange::MyHandle;
use serde::Deserialize;
use super::{
    AdminPermissionSet, BasicPermissionSet, CaPermissionSet, ConfPermission,
    Permission,
};


//------------ Role ----------------------------------------------------------

/// A set of access permissions for resources.
///
/// Roles provide an intermediary for assigning access permissions to users
/// by managing [permission sets][PermissionSet]. Separate sets can be
/// provided for specific resources, all other resources, and requests that
/// do not operate on resources.
///
/// Currently, roles are given names and are defined in
/// [Config::auth_roles][crate::config::Config::auth_roles] and
/// referenced by authorization providers through those names.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(from = "RoleConf")]
pub struct Role {
    /// Basic permissions for the role.
    basic: BasicPermissionSet,

    /// Permissions for admin tasks.
    admin: AdminPermissionSet,

    /// Permissions for access to any CA.
    any_ca: CaPermissionSet,

    /// Permissions for access to specific CAs.
    ca: HashMap<MyHandle, CaPermissionSet>,
}

impl Role {
    /// Creates the special admin role.
    ///
    /// This role allows all access to everything.
    pub fn admin() -> Self {
        Self::simple(
            BasicPermissionSet::ANY,
            AdminPermissionSet::ANY,
            CaPermissionSet::ANY,
        )
    }

    /// Creates the default read-write role.
    ///
    /// This role uses read-write admin access and read-write access to all
    /// CAs.
    pub fn readwrite() -> Self {
        Self::simple(
            BasicPermissionSet::READWRITE,
            AdminPermissionSet::READWRITE,
            CaPermissionSet::READWRITE,
        )
    }

    /// Creates the default read-only role.
    ///
    /// This role uses `PermissionSet::READONLY` for everything.
    pub fn readonly() -> Self {
        Self::simple(
            BasicPermissionSet::READONLY,
            AdminPermissionSet::READONLY,
            CaPermissionSet::READONLY,
        )
    }

    /// Creates the special testbed role.
    ///
    /// This role uses `PermissionSet::TESTBED` for everything.
    pub fn testbed() -> Self {
        Self::simple(
            BasicPermissionSet::TESTBED,
            AdminPermissionSet::TESTBED,
            CaPermissionSet::TESTBED,
        )

    }

    /// Creates the anonymous special role.
    ///
    /// This role allows nothing.
    pub fn anonymous() -> Self {
        Self::simple(
            BasicPermissionSet::NONE,
            AdminPermissionSet::NONE,
            CaPermissionSet::NONE,
        )
    }

    /// Creates a role that uses the provided permission set for all access.
    pub fn simple(
        basic: BasicPermissionSet,
        admin: AdminPermissionSet,
        any_ca: CaPermissionSet,
    ) -> Self {
        Self {
            basic, admin, any_ca,
            ca: Default::default(),
        }
    }

    /// Creates a comples role.
    pub fn complex(
        basic: BasicPermissionSet,
        admin: AdminPermissionSet,
        any_ca: CaPermissionSet,
        ca: HashMap<MyHandle, CaPermissionSet>
    ) -> Self {
        Self { basic, admin, any_ca, ca }
    }

    /// Returns whether access is allowed.
    ///
    /// The method whether the role allows access with the provided
    /// `permission` to the provided `resource`. If the resource is `None`,
    /// access for non-resource requests is checked.
    ///
    /// Returns `true` if access is allowed or `false` if not.
    pub fn is_allowed(&self, permission: Permission) -> bool {
        match permission {
            Permission::Basic(permission) => self.basic.has(permission),
            Permission::Admin(permission) => self.admin.has(permission),
            Permission::Ca(permission, handle) => {
                match self.ca.get(handle) {
                    Some(target) => target.has(permission),
                    None => self.any_ca.has(permission),
                }
            }
        }
    }
}

impl From<RoleConf> for Role {
    fn from(src: RoleConf) -> Self {
        let mut basic = BasicPermissionSet::NONE;
        let mut admin = AdminPermissionSet::NONE;
        let mut ca = CaPermissionSet::NONE;

        for permission in src.permissions {
            match permission {
                ConfPermission::Basic(permission) => {
                    basic = basic.add(permission);
                }
                ConfPermission::Admin(permission) => {
                    admin = admin.add(permission);
                }
                ConfPermission::Ca(permission) => {
                    ca = ca.add(permission);
                }
                ConfPermission::Any => {
                    basic = BasicPermissionSet::ANY;
                    admin = AdminPermissionSet::ANY;
                    ca = CaPermissionSet::ANY;
                }
                ConfPermission::Read => {
                    basic = basic.add_set(BasicPermissionSet::CONF_READ);
                    admin = admin.add_set(AdminPermissionSet::CONF_READ);
                    ca = ca.add_set(CaPermissionSet::CONF_READ);
                }
                ConfPermission::Update => {
                    basic = basic.add_set(BasicPermissionSet::CONF_UPDATE);
                    admin = admin.add_set(AdminPermissionSet::CONF_UPDATE);
                    ca = ca.add_set(CaPermissionSet::CONF_UPDATE);
                }
            }
        }

        match src.cas {
            Some(cas) => {
                Self::complex(
                    basic,
                    admin,
                    CaPermissionSet::NONE,
                    cas.into_iter().map(|handle| (handle, ca)).collect()
                )
            }
            None => Self::simple(basic, admin, ca)
        }
    }
}


//------------ RoleConf ------------------------------------------------------

/// The role definition used in the config file.
///
/// This currently only allows creation of a subset of the things that
/// [`Role`] supports. This is on purpose to keep the config format simple.
#[derive(Clone, Debug, Deserialize)]
struct RoleConf {
    /// The permission set to use.
    permissions: Vec<ConfPermission>,

    /// An optional list of resources to limit access to.
    ///
    /// If this is `None`, access to all resources will be allowed.
    cas: Option<Vec<MyHandle>>,
}


//------------ RoleMap -------------------------------------------------------

/// A mapping storing roles under a name.
///
/// Roles are stored behind an arc to users to keep a keep of the role around.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct RoleMap(HashMap<String, Arc<Role>>);

impl RoleMap {
    /// Creates a new, empty role map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the given role.
    pub fn add(
        &mut self, name: impl Into<String>, role: impl Into<Arc<Role>>
    ) {
        self.0.insert(name.into(), role.into());
    }

    /// Returns whether the map contains a role by the given name.
    pub fn contains(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    /// Returns the role of the given name if present.
    pub fn get(&self, name: &str) -> Option<Arc<Role>> {
        self.0.get(name).cloned()
    }
}

