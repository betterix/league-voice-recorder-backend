use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::RwLock;
use tracing::{info, warn};

use crate::db::models::PovVideoResponse;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PovRoleSlot {
    pub role: String,
    pub champion: String,
    pub player_name: Option<String>,
    pub uploaded: bool,
    pub filename: Option<String>,
    pub file_size: Option<i64>,
    pub sha256: Option<String>,
    pub stream_url: Option<String>,
    pub icon_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchPlayerStats {
    pub team_id: i64,
    pub role: String,
    pub champion: String,
    pub player_name: String,
    pub kills: i64,
    pub deaths: i64,
    pub assists: i64,
    pub cs: i64,
    pub gold: i64,
    pub damage: i64,
    pub vision: i64,
    pub level: i64,
    pub win: bool,
    pub icon_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedGameData {
    pub game_length: Option<i64>,
    pub game_mode: Option<String>,
    pub queue_type: Option<String>,
    pub team_win: Option<bool>,
    pub pov_slots: Vec<PovRoleSlot>,
    pub scoreboard: Vec<MatchPlayerStats>,
}

pub fn canonical_champion_slug(name: &str) -> String {
    name.chars().filter(|c| c.is_ascii_alphanumeric()).collect()
}

fn normalize_role(raw: &str) -> (&'static str, usize) {
    match raw.trim().to_ascii_uppercase().as_str() {
        "TOP" => ("TOP", 0),
        "JUNGLE" | "JGL" => ("JUNGLE", 1),
        "MIDDLE" | "MID" => ("MID", 2),
        "BOTTOM" | "BOT" | "ADC" => ("ADC", 3),
        "UTILITY" | "SUPPORT" | "SUP" => ("SUPPORT", 4),
        _ => ("FLEX", 5),
    }
}

fn stat_i64(stats: &Value, keys: &[&str]) -> i64 {
    for k in keys {
        if let Some(v) = stats.get(*k).and_then(|v| v.as_i64()) {
            return v;
        }
    }
    0
}

fn extract_players_from_json(val: &Value) -> Vec<(i64, bool, String, String, String, Value)> {
    // Returns (team_id, is_local, role_raw, champion_name, player_name, stats_obj)
    let mut out = Vec::new();

    // Format 1: LCU eog-stats-block (`teams[].players[]`)
    if let Some(teams) = val.get("teams").and_then(|v| v.as_array()) {
        for team in teams {
            let team_id = team.get("teamId").and_then(|v| v.as_i64()).unwrap_or(100);
            if let Some(players) = team.get("players").and_then(|v| v.as_array()) {
                for p in players {
                    let champ = p
                        .get("championName")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    if champ.is_empty() {
                        continue;
                    }
                    let is_local = p
                        .get("isLocalPlayer")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let sel = p
                        .get("selectedPosition")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let det = p
                        .get("detectedTeamPosition")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let role_raw = if !sel.is_empty() && !sel.eq_ignore_ascii_case("Invalid") {
                        sel.to_string()
                    } else if !det.is_empty() && !det.eq_ignore_ascii_case("Invalid") {
                        det.to_string()
                    } else {
                        String::new()
                    };
                    let player_name = p
                        .get("riotIdGameName")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| p.get("summonerName").and_then(|v| v.as_str()))
                        .unwrap_or("Player")
                        .to_string();
                    let stats = p.get("stats").cloned().unwrap_or(Value::Null);
                    let p_team = p.get("teamId").and_then(|v| v.as_i64()).unwrap_or(team_id);
                    out.push((p_team, is_local, role_raw, champ, player_name, stats));
                }
            }
        }
        return out;
    }

    // Format 2: Riot Match-v5 (`info.participants[]` or top-level `participants[]`)
    let participants = val
        .get("info")
        .and_then(|i| i.get("participants"))
        .and_then(|p| p.as_array())
        .or_else(|| val.get("participants").and_then(|p| p.as_array()));

    if let Some(parts) = participants {
        for p in parts {
            let champ = p
                .get("championName")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if champ.is_empty() {
                continue;
            }
            let team_id = p.get("teamId").and_then(|v| v.as_i64()).unwrap_or(100);
            let role_raw = p
                .get("teamPosition")
                .and_then(|v| v.as_str())
                .or_else(|| p.get("individualPosition").and_then(|v| v.as_str()))
                .unwrap_or("")
                .to_string();
            let player_name = p
                .get("riotIdGameName")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .or_else(|| p.get("summonerName").and_then(|v| v.as_str()))
                .unwrap_or("Player")
                .to_string();
            out.push((team_id, false, role_raw, champ, player_name, p.clone()));
        }
    }

    out
}

/// Build role-ordered POV slots and scoreboard stats from `game_data/{game_id}.json` + uploaded POVs.
pub async fn build_game_view(
    game_id: &str,
    storage_dir: &Path,
    uploaded_povs: &[PovVideoResponse],
) -> Option<ParsedGameData> {
    let json_path = storage_dir
        .join("game_data")
        .join(format!("{game_id}.json"));
    let raw = tokio::fs::read(&json_path).await.ok()?;
    let val: Value = serde_json::from_slice(&raw).ok()?;

    let game_length = val.get("gameLength").and_then(|v| v.as_i64()).or_else(|| {
        val.get("info")
            .and_then(|i| i.get("gameDuration"))
            .and_then(|v| v.as_i64())
    });
    let game_mode = val
        .get("gameMode")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let queue_type = val
        .get("queueType")
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let players = extract_players_from_json(&val);
    let mut uploaded_map: HashMap<String, &PovVideoResponse> = HashMap::new();
    for p in uploaded_povs {
        uploaded_map.insert(canonical_champion_slug(&p.champion).to_ascii_lowercase(), p);
    }

    // Determine primary POV team: local player's team, else team with uploaded POV, else first team
    let primary_team = players
        .iter()
        .find(|(_, is_local, _, _, _, _)| *is_local)
        .map(|(t, _, _, _, _, _)| *t)
        .or_else(|| {
            players
                .iter()
                .find(|(_, _, _, champ, _, _)| {
                    uploaded_map.contains_key(&canonical_champion_slug(champ).to_ascii_lowercase())
                })
                .map(|(t, _, _, _, _, _)| *t)
        })
        .or_else(|| players.first().map(|(t, _, _, _, _, _)| *t))
        .unwrap_or(100);

    let mut scoreboard: Vec<(usize, MatchPlayerStats)> = Vec::new();
    let mut pov_slots_indexed: Vec<(usize, PovRoleSlot)> = Vec::new();
    let mut seen_uploaded: std::collections::HashSet<String> = std::collections::HashSet::new();

    for (team_id, _is_local, role_raw, champ, player_name, stats) in players {
        let (role_label, order) = normalize_role(&role_raw);
        let slug = canonical_champion_slug(&champ);
        let icon_url = format!("/pov/assets/champions/{}.png", slug);

        let kills = stat_i64(&stats, &["CHAMPIONS_KILLED", "kills"]);
        let deaths = stat_i64(&stats, &["NUM_DEATHS", "deaths"]);
        let assists = stat_i64(&stats, &["ASSISTS", "assists"]);
        let minions = stat_i64(&stats, &["MINIONS_KILLED", "totalMinionsKilled"]);
        let neutral = stat_i64(&stats, &["NEUTRAL_MINIONS_KILLED", "neutralMinionsKilled"]);
        let gold = stat_i64(&stats, &["GOLD_EARNED", "goldEarned"]);
        let damage = stat_i64(
            &stats,
            &[
                "TOTAL_DAMAGE_DEALT_TO_CHAMPIONS",
                "totalDamageDealtToChampions",
            ],
        );
        let vision = stat_i64(&stats, &["VISION_SCORE", "visionScore"]);
        let level = stat_i64(&stats, &["LEVEL", "champLevel"]).max(1);
        let win = stats
            .get("WIN")
            .and_then(|v| v.as_i64())
            .map(|w| w == 1)
            .or_else(|| stats.get("win").and_then(|v| v.as_bool()))
            .unwrap_or(false);

        scoreboard.push((
            order,
            MatchPlayerStats {
                team_id,
                role: role_label.to_string(),
                champion: champ.clone(),
                player_name: player_name.clone(),
                kills,
                deaths,
                assists,
                cs: minions + neutral,
                gold,
                damage,
                vision,
                level,
                win,
                icon_url: icon_url.clone(),
            },
        ));

        if team_id == primary_team {
            let key = canonical_champion_slug(&champ).to_ascii_lowercase();
            let pov = uploaded_map.get(&key).copied();
            if pov.is_some() {
                seen_uploaded.insert(key);
            }
            pov_slots_indexed.push((
                order,
                PovRoleSlot {
                    role: role_label.to_string(),
                    champion: champ,
                    player_name: Some(player_name),
                    uploaded: pov.is_some(),
                    filename: pov.map(|p| p.filename.clone()),
                    file_size: pov.map(|p| p.file_size),
                    sha256: pov.map(|p| p.sha256.clone()),
                    stream_url: pov.map(|p| format!("/pov/stream/{}/{}", game_id, p.champion)),
                    icon_url,
                },
            ));
        }
    }

    // Append any uploaded POVs whose champion wasn't in the primary team list
    for p in uploaded_povs {
        if !seen_uploaded.contains(&canonical_champion_slug(&p.champion).to_ascii_lowercase()) {
            pov_slots_indexed.push((
                6,
                PovRoleSlot {
                    role: "POV".to_string(),
                    champion: p.champion.clone(),
                    player_name: None,
                    uploaded: true,
                    filename: Some(p.filename.clone()),
                    file_size: Some(p.file_size),
                    sha256: Some(p.sha256.clone()),
                    stream_url: Some(format!("/pov/stream/{}/{}", game_id, p.champion)),
                    icon_url: format!(
                        "/pov/assets/champions/{}.png",
                        canonical_champion_slug(&p.champion)
                    ),
                },
            ));
        }
    }

    pov_slots_indexed.sort_by_key(|(order, _)| *order);
    scoreboard.sort_by_key(|(order, _)| (*order,));
    scoreboard.sort_by_key(|(_, s)| s.team_id);

    let scoreboard_vec: Vec<MatchPlayerStats> = scoreboard.into_iter().map(|(_, s)| s).collect();
    let team_win = scoreboard_vec
        .iter()
        .find(|s| s.team_id == primary_team)
        .map(|s| s.win);

    Some(ParsedGameData {
        game_length,
        game_mode,
        queue_type,
        team_win,
        pov_slots: pov_slots_indexed.into_iter().map(|(_, s)| s).collect(),
        scoreboard: scoreboard_vec,
    })
}

/// Cached Data Dragon version + champion key map so each champion icon is downloaded at most once.
#[derive(Clone, Default)]
pub struct ChampionIconCache {
    ddragon_version: Arc<RwLock<Option<String>>>,
    champ_key_map: Arc<RwLock<Option<HashMap<String, String>>>>,
}

impl ChampionIconCache {
    pub fn new() -> Self {
        Self::default()
    }

    async fn resolve_version_and_map(
        &self,
        storage_dir: &Path,
        client: &reqwest::Client,
    ) -> Option<(String, HashMap<String, String>)> {
        {
            let v = self.ddragon_version.read().await;
            let m = self.champ_key_map.read().await;
            if let (Some(ver), Some(map)) = (v.as_ref(), m.as_ref()) {
                return Some((ver.clone(), map.clone()));
            }
        }

        let assets_dir = storage_dir.join("assets");
        let _ = tokio::fs::create_dir_all(&assets_dir).await;
        let meta_cache_path = assets_dir.join("ddragon_champions.json");

        // Try fetching latest Data Dragon version
        let version = match client
            .get("https://ddragon.leagueoflegends.com/api/versions.json")
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => resp
                .json::<Vec<String>>()
                .await
                .ok()
                .and_then(|v| v.into_iter().next()),
            _ => None,
        }
        .unwrap_or_else(|| "15.24.1".to_string());

        // Load or fetch champion.json mapping (normalizes e.g. "Wukong" -> "MonkeyKing", "Fiddlesticks" -> "FiddleSticks")
        let champ_json_bytes = if meta_cache_path.exists() {
            tokio::fs::read(&meta_cache_path).await.ok()
        } else {
            let url = format!(
                "https://ddragon.leagueoflegends.com/cdn/{}/data/en_US/champion.json",
                version
            );
            match client.get(&url).send().await {
                Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                    Ok(bytes) => {
                        let _ = tokio::fs::write(&meta_cache_path, &bytes).await;
                        Some(bytes.to_vec())
                    }
                    Err(_) => None,
                },
                _ => None,
            }
        };

        let mut map = HashMap::new();
        map.insert("nunuwillump".to_string(), "Nunu".to_string());
        map.insert("renataglasc".to_string(), "Renata".to_string());
        map.insert("wukong".to_string(), "MonkeyKing".to_string());
        if let Some(bytes) = champ_json_bytes
            && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
            && let Some(data) = val.get("data").and_then(|d| d.as_object())
        {
            for (id_key, obj) in data {
                map.insert(id_key.to_ascii_lowercase(), id_key.clone());
                if let Some(name) = obj.get("name").and_then(|n| n.as_str()) {
                    let stripped: String =
                        name.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
                    map.insert(stripped.to_ascii_lowercase(), id_key.clone());
                }
            }
        }

        *self.ddragon_version.write().await = Some(version.clone());
        *self.champ_key_map.write().await = Some(map.clone());
        Some((version, map))
    }

    /// Return local cached PNG path for `{champion}.png`, downloading from Data Dragon once if absent.
    pub async fn get_or_fetch_icon(&self, champion: &str, storage_dir: &Path) -> Option<PathBuf> {
        let clean: String = champion
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        if clean.is_empty() {
            return None;
        }

        let icons_dir = storage_dir.join("assets").join("champions");
        let local_path = icons_dir.join(format!("{clean}.png"));
        if local_path.exists() {
            return Some(local_path);
        }

        let _ = tokio::fs::create_dir_all(&icons_dir).await;
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .ok()?;

        let (version, map) = self.resolve_version_and_map(storage_dir, &client).await?;
        let ddragon_key = map
            .get(&clean.to_ascii_lowercase())
            .cloned()
            .unwrap_or_else(|| clean.clone());

        let url = format!(
            "https://ddragon.leagueoflegends.com/cdn/{}/img/champion/{}.png",
            version, ddragon_key
        );

        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(bytes) = resp.bytes().await
                    && !bytes.is_empty()
                {
                    let tmp = icons_dir.join(format!("{clean}.png.tmp"));
                    if tokio::fs::write(&tmp, &bytes).await.is_ok()
                        && tokio::fs::rename(&tmp, &local_path).await.is_ok()
                    {
                        info!("Cached champion icon locally: {}", local_path.display());
                        return Some(local_path);
                    }
                }
            }
            Ok(resp) => {
                warn!(
                    "Data Dragon returned {} for champion icon {} ({})",
                    resp.status(),
                    clean,
                    url
                );
            }
            Err(e) => {
                warn!("Failed to fetch champion icon {}: {}", clean, e);
            }
        }

        None
    }
}
