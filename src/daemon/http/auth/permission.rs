//! Permissions and permission sets.
//!
//! This is a private module. Its public items are re-exported by the parent.

use std::{fmt, str};
use std::str::FromStr;
use rpki::ca::idexchange::MyHandle;
use serde::{Deserialize, Serialize};


//------------ Permission Types ----------------------------------------------

macro_rules! define_permission {
    (
        $(
            $(#[$type_attr:meta])*
            $type:ident {
                $(
                    $(#[$variant_attr:meta])*
                    ($variant:ident, $text:expr),
                )*
            }
        )*
    ) => {
        $(
            $(#[$type_attr])*
            #[derive(Clone, Copy, Debug, Deserialize, Serialize)]
            #[repr(u32)]
            pub enum $type {
                $(
                    $(#[$variant_attr])*
                    #[serde(rename = $text)]
                    $variant,
                )*
            }

            impl $type {
                const ALL: &'static[Self] = &[
                    $( Self::$variant, )*
                ];

                pub fn iter() -> impl Iterator<Item = Self> {
                    Self::ALL.iter().copied()
                }
            }

            impl str::FromStr for $type {
                type Err = &'static str;

                fn from_str(s: &str) -> Result<Self, Self::Err> {
                    match s {
                        $( $text => Ok(Self::$variant), )*
                        _ => Err("unknown permission")
                    }
                }
            }

            impl fmt::Display for $type {
                fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
                    f.write_str(
                        match *self {
                            $(
                                Self::$variant => ($text),
                            )*
                        }
                    )
                }
            }
        )*
    }
}

define_permission! {
    BasicPermission {
        (Login, "login"),
    }

    AdminPermission {
        (PubAdmin, "pub-admin"),
        (PubList, "pub-list"),
        (PubRead, "pub-read"),
        (PubCreate, "pub-create"),
        (PubDelete, "pub-delete"),
        (CaList, "ca-list"),
        (CaCreate, "ca-create"),
        (CaAdmin, "ca-admin"),
        (CaDelete, "ca-delete"),
        (TaAdmin, "ta-admin"),
    }

    CaPermission {
        (CaRead, "ca-read"),
        (CaUpdate, "ca-update"),
        (RoutesRead, "routes-read"),
        (RoutesUpdate, "routes-update"),
        (RoutesAnalysis, "routes-analysis"),
        (AspasRead, "aspas-read"),
        (AspasUpdate, "aspas-update"),
        (BgpsecRead, "bgpsec-read"),
        (BgpsecUpdate, "bgpsec-update"),
        (RtaList, "rta-list"),
        (RtaRead, "rta-read"),
        (RtaUpdate, "rta-update"),
    }
}


//------------ ConfPermission ------------------------------------------------

/// A named permission as given in the config file.
///
/// This includes all the permissions themselves plus the three “glob”
/// permissions `"list"`, `"read"`, `"create"`, `"delete"`, and `"admin"`
/// which include all the respective permissions for all components.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(try_from = "String")]
pub enum ConfPermission {
    Basic(BasicPermission),
    Admin(AdminPermission),
    Ca(CaPermission),
    Any,
    Read,
    Update,
}

impl TryFrom<String> for ConfPermission {
    type Error = String;

    fn try_from(src: String) -> Result<Self, Self::Error> {
        if let Ok(res) = BasicPermission::from_str(&src) {
            return Ok(Self::Basic(res))
        }
        if let Ok(res) = AdminPermission::from_str(&src) {
            return Ok(Self::Admin(res))
        }
        if let Ok(res) = CaPermission::from_str(&src) {
            return Ok(Self::Ca(res))
        }

        match src.as_str() {
            "any" => Ok(Self::Any),
            "read" => Ok(Self::Read),
            "update" => Ok(Self::Update),
            _ => Err(format!("unknown permission {src}"))
        }
    }
}


//------------ BasicPermissionSet -------------------------------------------

/// A set of permissions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BasicPermissionSet(u32);

impl BasicPermissionSet {
    const fn mask(permission: BasicPermission) -> u32 {
        1u32 << (permission as u32)
    }

    #[must_use]
    pub const fn add(self, permission: BasicPermission) -> Self {
        Self(self.0 | Self::mask(permission))
    }

    #[must_use]
    pub const fn add_set(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn remove(self, permission: BasicPermission) -> Self {
        Self(self.0 & !Self::mask(permission))
    }

    pub fn has(self, permission: BasicPermission) -> bool {
        self.0 & Self::mask(permission) != 0
    }

    pub fn iter(self) -> impl Iterator<Item = BasicPermission> {
        BasicPermission::iter().filter(move |perm| self.has(*perm))
    }

    const fn from_permissions(mut slice: &[BasicPermission]) -> Self {
        let mut res = Self(0);
        while let Some((head, tail)) = slice.split_first() {
            res = res.add(*head);
            slice = tail;
        }
        res
    }
}


//------------ AdminPermissionSet -------------------------------------------

/// A set of permissions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AdminPermissionSet(u32);

impl AdminPermissionSet {
    const fn mask(permission: AdminPermission) -> u32 {
        1u32 << (permission as u32)
    }

    #[must_use]
    pub const fn add(self, permission: AdminPermission) -> Self {
        Self(self.0 | Self::mask(permission))
    }

    #[must_use]
    pub const fn add_set(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn remove(self, permission: AdminPermission) -> Self {
        Self(self.0 & !Self::mask(permission))
    }

    pub fn has(self, permission: AdminPermission) -> bool {
        self.0 & Self::mask(permission) != 0
    }

    pub fn iter(self) -> impl Iterator<Item = AdminPermission> {
        AdminPermission::iter().filter(move |perm| self.has(*perm))
    }

    const fn from_permissions(mut slice: &[AdminPermission]) -> Self {
        let mut res = Self(0);
        while let Some((head, tail)) = slice.split_first() {
            res = res.add(*head);
            slice = tail;
        }
        res
    }
}


//------------ CaPermissionSet -----------------------------------------------

/// A set of permissions.
#[derive(Clone, Copy, Debug, Default,Eq, PartialEq)]
pub struct CaPermissionSet(u32);

impl CaPermissionSet {
    const fn mask(permission: CaPermission) -> u32 {
        1u32 << (permission as u32)
    }

    #[must_use]
    pub const fn add(self, permission: CaPermission) -> Self {
        Self(self.0 | Self::mask(permission))
    }

    #[must_use]
    pub const fn add_set(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn remove(self, permission: CaPermission) -> Self {
        Self(self.0 & !Self::mask(permission))
    }

    pub fn has(self, permission: CaPermission) -> bool {
        self.0 & Self::mask(permission) != 0
    }

    pub fn iter(self) -> impl Iterator<Item = CaPermission> {
        CaPermission::iter().filter(move |perm| self.has(*perm))
    }

    const fn from_permissions(mut slice: &[CaPermission]) -> Self {
        let mut res = Self(0);
        while let Some((head, tail)) = slice.split_first() {
            res = res.add(*head);
            slice = tail;
        }
        res
    }
}


//------------ Permission ----------------------------------------------------

#[derive(Clone, Copy, Debug)]
pub enum Permission<'a> {
    Basic(BasicPermission),
    Admin(AdminPermission),
    Ca(CaPermission, &'a MyHandle),
}

impl<'a> From<BasicPermission> for Permission<'a> {
    fn from(src: BasicPermission) -> Self {
        Self::Basic(src)
    }
}

impl<'a> From<AdminPermission> for Permission<'a> {
    fn from(src: AdminPermission) -> Self {
        Self::Admin(src)
    }
}


//------------ policy --------------------------------------------------------

mod policy {
    use super::BasicPermissionSet;
    use super::BasicPermission::*;
    use super::AdminPermissionSet;
    use super::AdminPermission::*;
    use super::CaPermissionSet;
    use super::CaPermission::*;

    impl BasicPermissionSet {
        pub const ANY: Self = Self(u32::MAX);

        pub const NONE: Self = Self(0);

        pub const READONLY: Self = Self::from_permissions(&[
            Login,
        ]);

        pub const READWRITE: Self = Self::from_permissions(&[
            Login,
        ]);

        pub const TESTBED: Self = Self::NONE;

        pub const CONF_READ: Self = Self::ANY;
        pub const CONF_UPDATE: Self = Self::ANY;
    }

    impl AdminPermissionSet {
        pub const ANY: Self = Self(u32::MAX);

        pub const NONE: Self = Self(0);

        pub const READONLY: Self = Self::from_permissions(&[
            CaList,
            PubList,
            PubRead,
        ]);

        pub const READWRITE: Self = Self::from_permissions(&[
            CaList,
            CaCreate,
            PubList,
            PubRead,
            PubCreate,
            PubDelete,
        ]);

        pub const TESTBED: Self = Self::from_permissions(&[
            PubRead,
            PubCreate,
            PubDelete,
            PubAdmin
        ]);

        pub const CONF_READ: Self = Self::NONE;
        pub const CONF_UPDATE: Self = Self::NONE;
    }

    impl CaPermissionSet {
        pub const ANY: Self = Self(u32::MAX);

        pub const NONE: Self = Self(0);

        pub const READONLY: Self = Self::from_permissions(&[
            CaRead,
            RoutesRead,
            RoutesAnalysis,
            AspasRead,
            BgpsecRead,
            RtaList,
            RtaRead
        ]);

        pub const READWRITE: Self = Self::from_permissions(&[
            CaRead,
            CaUpdate,
            RoutesRead,
            RoutesAnalysis,
            RoutesUpdate,
            AspasRead,
            AspasUpdate,
            BgpsecRead,
            BgpsecUpdate,
            RtaList,
            RtaRead,
            RtaUpdate
        ]);

        pub const TESTBED: Self = Self::from_permissions(&[
            CaRead,
            CaUpdate,
        ]);

        pub const CONF_READ: Self = Self::from_permissions(&[
            CaRead,
            RoutesRead, RoutesAnalysis,
            AspasRead,
            BgpsecRead,
            RtaRead,
        ]);

        pub const CONF_UPDATE: Self = Self::from_permissions(&[
            RoutesUpdate, BgpsecUpdate, RtaUpdate,
        ]);
    }
}

