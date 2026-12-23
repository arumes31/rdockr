//! Access rules shared by the API areas: team membership, environment access policies and
//! resource controls. Everything here fails closed: missing or malformed data means no access.
use super::Claims;
use crate::db;
use serde_json::{Value, json};

pub const MEMBERSHIPS: &str = "team_membership";
pub const RESOURCE_CONTROLS: &str = "resource_control";
pub const TEAM_LEADER: i64 = 1;
pub const TEAM_MEMBER: i64 = 2;

/// Resource control types.
pub mod rc_type {
    pub const CONTAINER: i64 = 1;
    pub const SERVICE: i64 = 2;
    pub const VOLUME: i64 = 3;
    pub const NETWORK: i64 = 4;
    pub const SECRET: i64 = 5;
    pub const STACK: i64 = 6;
    pub const CONFIG: i64 = 7;
}

/// A stack's resource control id: `<endpoint id>_<stack name>`.
pub fn stack_rc_id(endpoint_id: &Value, name: &str) -> String {
    format!("{}_{name}", endpoint_id.as_i64().unwrap_or_default())
}

fn rc_of<'a>(rcs: &'a [Value], id: &str, kind: i64) -> Option<&'a Value> {
    rcs.iter()
        .find(|r| r["ResourceId"] == id && r["Type"] == kind)
}

/// The control that applies to a Docker resource: its own control, else the one of the swarm service
/// or stack (swarm or compose) its labels name.
pub fn find_docker_rc(
    rcs: &[Value],
    kind: i64,
    id: &str,
    labels: &Value,
    endpoint_id: &Value,
) -> Option<Value> {
    let label = |k: &str| labels[k].as_str().filter(|v| !v.is_empty());
    rc_of(rcs, id, kind)
        .or_else(|| {
            label("com.docker.swarm.service.id").and_then(|s| rc_of(rcs, s, rc_type::SERVICE))
        })
        .or_else(|| {
            ["com.docker.stack.namespace", "com.docker.compose.project"]
                .iter()
                .filter_map(|k| label(k))
                .find_map(|n| rc_of(rcs, &stack_rc_id(endpoint_id, n), rc_type::STACK))
        })
        .cloned()
}

/// The control shown on the system networks (bridge, host, ...): public, built in.
pub fn system_network_rc(id: &str, name: &str) -> Option<Value> {
    ["bridge", "host", "ingress", "nat", "none"]
        .contains(&name)
        .then(|| {
            let mut rc = new_rc(id, rc_type::NETWORK, &[], &[]);
            rc["Id"] = 0.into();
            rc["Public"] = true.into();
            rc["System"] = true.into();
            rc
        })
}

pub fn memberships_of(c: &db::Db, user_id: i64) -> rusqlite::Result<Vec<Value>> {
    Ok(db::list(c, MEMBERSHIPS)?
        .into_iter()
        .filter(|m| m["UserID"] == user_id)
        .collect())
}

pub fn team_ids(c: &db::Db, user_id: i64) -> rusqlite::Result<Vec<i64>> {
    Ok(memberships_of(c, user_id)?
        .iter()
        .filter_map(|m| m["TeamID"].as_i64())
        .collect())
}

pub fn is_leader(c: &db::Db, user_id: i64, team_id: i64) -> rusqlite::Result<bool> {
    Ok(memberships_of(c, user_id)?
        .iter()
        .any(|m| m["TeamID"] == team_id && m["Role"] == TEAM_LEADER))
}

/// Admins use every environment; others need an entry in the environment's or its group's
/// user or team access policies.
pub fn can_use_endpoint(c: &db::Db, who: &Claims, e: &Value) -> rusqlite::Result<bool> {
    if who.is_admin() {
        return Ok(true);
    }
    let teams = team_ids(c, who.id)?;
    let allows = |obj: &Value| {
        let has = |field: &str, id: i64| {
            obj[field]
                .as_object()
                .is_some_and(|m| m.contains_key(&id.to_string()))
        };
        has("UserAccessPolicies", who.id) || teams.iter().any(|t| has("TeamAccessPolicies", *t))
    };
    if allows(e) {
        return Ok(true);
    }
    let gid = e["GroupId"].as_i64().unwrap_or(1);
    if let Some(g) = db::get(c, super::endpoint_groups::BUCKET, gid)?
        && allows(&g)
    {
        return Ok(true);
    }
    Ok(false)
}

/// Whether `who` (in `teams`) may use the resource guarded by `rc`. No control = admins only.
pub fn rc_allows(rc: Option<&Value>, who: &Claims, teams: &[i64]) -> bool {
    if who.is_admin() {
        return true;
    }
    let Some(rc) = rc else { return false };
    if rc["AdministratorsOnly"] == true {
        return false;
    }
    let listed = |field: &str, key: &str, id: i64| {
        rc[field]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x[key] == id))
    };
    rc["Public"] == true
        || listed("UserAccesses", "UserId", who.id)
        || teams.iter().any(|t| listed("TeamAccesses", "TeamId", *t))
}

pub fn find_rc(c: &db::Db, resource_id: &str, kind: i64) -> rusqlite::Result<Option<Value>> {
    Ok(db::list(c, RESOURCE_CONTROLS)?
        .into_iter()
        .find(|r| r["ResourceId"] == resource_id && r["Type"] == kind))
}

pub fn new_rc(resource_id: &str, kind: i64, users: &[i64], teams: &[i64]) -> Value {
    json!({
        "ResourceId": resource_id, "SubResourceIds": [], "Type": kind,
        "UserAccesses": users.iter().map(|u| json!({"UserId": u, "AccessLevel": 1})).collect::<Vec<_>>(),
        "TeamAccesses": teams.iter().map(|t| json!({"TeamId": t, "AccessLevel": 1})).collect::<Vec<_>>(),
        "Public": false, "AdministratorsOnly": false, "System": false
    })
}

pub fn delete_rcs_for(c: &db::Db, resource_id: &str, kind: i64) -> rusqlite::Result<()> {
    for r in db::list(c, RESOURCE_CONTROLS)? {
        if r["ResourceId"] == resource_id && r["Type"] == kind {
            db::delete(c, RESOURCE_CONTROLS, r["Id"].as_i64().unwrap_or_default())?;
        }
    }
    Ok(())
}

pub enum Principal {
    User(i64),
    Team(i64),
}

/// Removes every grant held by a deleted user or team: memberships, environment policies and
/// resource control entries.
pub fn purge_principal(c: &db::Db, p: Principal) -> rusqlite::Result<()> {
    super::kube_access::forget();
    let (id, member_key, policy, rc_field, rc_key) = match p {
        Principal::User(id) => (id, "UserID", "UserAccessPolicies", "UserAccesses", "UserId"),
        Principal::Team(id) => (id, "TeamID", "TeamAccessPolicies", "TeamAccesses", "TeamId"),
    };
    for m in db::list(c, MEMBERSHIPS)? {
        if m[member_key] == id {
            db::delete(c, MEMBERSHIPS, m["Id"].as_i64().unwrap_or_default())?;
        }
    }
    for mut e in db::list(c, super::endpoints::BUCKET)? {
        if let Some(o) = e[policy].as_object_mut()
            && o.remove(&id.to_string()).is_some()
        {
            db::put(
                c,
                super::endpoints::BUCKET,
                e["Id"].as_i64().unwrap_or_default(),
                &e,
            )?;
        }
    }
    for mut g in db::list(c, super::endpoint_groups::BUCKET)? {
        if let Some(o) = g[policy].as_object_mut()
            && o.remove(&id.to_string()).is_some()
        {
            db::put(
                c,
                super::endpoint_groups::BUCKET,
                g["Id"].as_i64().unwrap_or_default(),
                &g,
            )?;
        }
    }
    if matches!(p, Principal::Team(_))
        && let Some(mut st) = db::get(c, super::settings::BUCKET, 1)?
        && st["OAuthSettings"]["DefaultTeamID"] == id
    {
        st["OAuthSettings"]["DefaultTeamID"] = 0.into();
        db::put(c, super::settings::BUCKET, 1, &st)?;
    }
    for mut r in db::list(c, RESOURCE_CONTROLS)? {
        if let Some(a) = r[rc_field].as_array_mut() {
            let before = a.len();
            a.retain(|x| x[rc_key] != id);
            if a.len() != before {
                db::put(
                    c,
                    RESOURCE_CONTROLS,
                    r["Id"].as_i64().unwrap_or_default(),
                    &r,
                )?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn who(id: i64, role: i64) -> Claims {
        Claims {
            id,
            username: "u".into(),
            role,
            scope: "default".into(),
            force_change_password: false,
            exp: 0,
            iat: 0,
            jti: String::new(),
            token_gen: 0,
        }
    }

    #[test]
    fn resource_control_rules() {
        let (admin, u2, u3) = (who(1, 1), who(2, 2), who(3, 2));
        let private = new_rc("x", 1, &[2], &[7]);
        assert!(rc_allows(None, &admin, &[]));
        assert!(!rc_allows(None, &u2, &[]), "no control = admins only");
        assert!(rc_allows(Some(&private), &u2, &[]));
        assert!(!rc_allows(Some(&private), &u3, &[]));
        assert!(rc_allows(Some(&private), &u3, &[7]), "via team");
        let mut public = private.clone();
        public["Public"] = true.into();
        assert!(rc_allows(Some(&public), &u3, &[]));
        let mut admins = public.clone();
        admins["AdministratorsOnly"] = true.into();
        assert!(!rc_allows(Some(&admins), &u2, &[]));
        assert!(rc_allows(Some(&admins), &admin, &[]));
    }

    #[test]
    fn inherited_controls() {
        let mut stack = new_rc("1_web", rc_type::STACK, &[2], &[]);
        stack["Id"] = 5.into();
        let rcs = vec![stack, new_rc("c1", rc_type::CONTAINER, &[3], &[])];
        let eid = json!(1);
        let found = |id: &str, labels: Value| {
            find_docker_rc(&rcs, 1, id, &labels, &eid).unwrap_or_default()
        };
        assert_eq!(found("c1", json!({}))["UserAccesses"][0]["UserId"], 3);
        assert_eq!(
            found("c2", json!({"com.docker.compose.project": "web"}))["Id"],
            5
        );
        assert!(found("c2", json!({"com.docker.compose.project": "db"})).is_null());
        assert!(system_network_rc("n", "bridge").is_some_and(|r| r["System"] == true));
        assert!(system_network_rc("n", "mine").is_none());
    }
}
