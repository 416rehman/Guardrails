// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::HashMap;
use std::sync::mpsc::SyncSender;

use grdr_agents::lineage::ancestor_chain_indicates_agent_or_untrusted;
use grdr_peer_os::{MAX_PARENT_CHAIN_DEPTH, OsPeerReader, PeerReader};
use grdr_strings::Locale;
use zbus::fdo::{self, DBusProxy};
use zbus::message::Header;
use zbus::{Connection, OwnedVariant, Str, Structure, Variant};

use crate::shell::{TrayMenuEntry, menu_divider_after};

const ROOT_ID: i32 = 0;

type Properties = HashMap<String, OwnedVariant>;
type Layout = (i32, Properties, Vec<OwnedVariant>);
type MenuEvent = (i32, String, OwnedVariant, u32);

#[derive(PartialEq, Eq)]
enum Row {
    Entry(TrayMenuEntry),
    Separator,
}

pub(crate) struct DbusMenu {
    entries: Vec<(i32, Row)>,
    revision: u32,
    next_id: i32,
    direction: &'static str,
    clicks: SyncSender<TrayMenuEntry>,
}

impl DbusMenu {
    pub(crate) fn new(clicks: SyncSender<TrayMenuEntry>) -> Self {
        Self {
            entries: Vec::new(),
            revision: 0,
            next_id: 1,
            direction: "ltr",
            clicks,
        }
    }

    pub(crate) fn replace(&mut self, menu: &[TrayMenuEntry], locale: Locale) -> Option<u32> {
        let mut rows = Vec::new();
        for (index, entry) in menu.iter().enumerate() {
            rows.push(Row::Entry(entry.clone()));
            if menu_divider_after(index, entry) {
                rows.push(Row::Separator);
            }
        }
        if self.entries.iter().map(|(_, row)| row).eq(&rows) && self.direction == locale.direction()
        {
            return None;
        }
        let mut previous = std::mem::take(&mut self.entries);
        for row in rows {
            let id = if let Some(index) = previous.iter().position(|(_, old)| old == &row) {
                previous.swap_remove(index).0
            } else {
                let id = self.next_id;
                self.next_id = self.next_id.saturating_add(1);
                id
            };
            self.entries.push((id, row));
        }
        self.direction = locale.direction();
        self.revision = self.revision.wrapping_add(1);
        Some(self.revision)
    }

    fn row(&self, id: i32) -> fdo::Result<&Row> {
        self.entries
            .iter()
            .find(|(item_id, _)| *item_id == id)
            .map(|(_, row)| row)
            .ok_or_else(|| fdo::Error::InvalidArgs("unknown menu item".to_owned()))
    }

    fn properties(&self, id: i32, names: &[String]) -> fdo::Result<Properties> {
        let mut props = match id {
            ROOT_ID => HashMap::from([("children-display".to_owned(), text("submenu"))]),
            _ => match self.row(id)? {
                Row::Separator => HashMap::from([("type".to_owned(), text("separator"))]),
                Row::Entry(entry) => HashMap::from([
                    ("label".to_owned(), text(&entry.label.replace('_', "__"))),
                    ("enabled".to_owned(), OwnedVariant::from(entry.enabled)),
                ]),
            },
        };
        if !names.is_empty() {
            props.retain(|name, _| names.contains(name));
        }
        Ok(props)
    }

    fn clicked_entry(&self, id: i32, event: &str) -> fdo::Result<Option<&TrayMenuEntry>> {
        if id == ROOT_ID {
            return Ok(None);
        }
        if let Row::Entry(entry) = self.row(id)?
            && event == "clicked"
            && entry.enabled
        {
            return Ok(Some(entry));
        }
        Ok(None)
    }
}

#[zbus::interface(name = "com.canonical.dbusmenu")]
impl DbusMenu {
    #[zbus(property)]
    fn version(&self) -> u32 {
        3
    }

    #[zbus(property)]
    fn text_direction(&self) -> &str {
        self.direction
    }

    #[zbus(property)]
    fn status(&self) -> &str {
        "normal"
    }

    #[zbus(property)]
    fn icon_theme_path(&self) -> Vec<String> {
        Vec::new()
    }

    #[zbus(out_args("revision", "layout"))]
    fn get_layout(
        &self,
        parent_id: i32,
        recursion_depth: i32,
        property_names: Vec<String>,
    ) -> fdo::Result<(u32, Layout)> {
        let properties = self.properties(parent_id, &property_names)?;
        let children = if parent_id == ROOT_ID && recursion_depth != 0 {
            self.entries
                .iter()
                .map(|(id, _)| {
                    let child = (
                        *id,
                        self.properties(*id, &property_names)?,
                        Vec::<OwnedVariant>::new(),
                    );
                    OwnedVariant::try_from(Variant::from(Structure::from(child)))
                        .map_err(|_| fdo::Error::Failed("could not encode menu layout".to_owned()))
                })
                .collect::<fdo::Result<_>>()?
        } else {
            Vec::new()
        };
        Ok((self.revision, (parent_id, properties, children)))
    }

    fn get_group_properties(
        &self,
        ids: Vec<i32>,
        property_names: Vec<String>,
    ) -> Vec<(i32, Properties)> {
        let ids = if ids.is_empty() {
            std::iter::once(ROOT_ID)
                .chain(self.entries.iter().map(|(id, _)| *id))
                .collect()
        } else {
            ids
        };
        ids.into_iter()
            .filter_map(|id| {
                self.properties(id, &property_names)
                    .ok()
                    .map(|props| (id, props))
            })
            .collect()
    }

    fn get_property(&self, id: i32, name: String) -> fdo::Result<OwnedVariant> {
        self.properties(id, &[])?
            .remove(&name)
            .or_else(|| match name.as_str() {
                "type" => Some(text("standard")),
                "enabled" | "visible" => Some(OwnedVariant::from(true)),
                _ => None,
            })
            .ok_or_else(|| fdo::Error::InvalidArgs("unknown menu property".to_owned()))
    }

    async fn event(
        &self,
        id: i32,
        event_id: &str,
        _data: OwnedVariant,
        _timestamp: u32,
        #[zbus(connection)] bus: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<()> {
        if let Some(entry) = self.clicked_entry(id, event_id)? {
            verify_desktop_caller(bus, &header).await?;
            let _ = self.clicks.try_send(entry.clone());
        }
        Ok(())
    }

    async fn event_group(
        &self,
        events: Vec<MenuEvent>,
        #[zbus(connection)] bus: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<Vec<i32>> {
        let mut clicked = Vec::new();
        let mut errors = Vec::new();
        for (id, event, _, _) in events {
            match self.clicked_entry(id, &event) {
                Ok(Some(entry)) => clicked.push(entry),
                Ok(None) => {}
                Err(_) => errors.push(id),
            }
        }
        if !clicked.is_empty() {
            verify_desktop_caller(bus, &header).await?;
            for entry in clicked {
                let _ = self.clicks.try_send(entry.clone());
            }
        }
        Ok(errors)
    }

    fn about_to_show(&self, id: i32) -> fdo::Result<bool> {
        if id != ROOT_ID {
            self.row(id)?;
        }
        Ok(false)
    }

    #[zbus(out_args("updates_needed", "id_errors"))]
    fn about_to_show_group(&self, ids: Vec<i32>) -> (Vec<i32>, Vec<i32>) {
        let errors = ids
            .into_iter()
            .filter(|id| self.about_to_show(*id).is_err())
            .collect();
        (Vec::new(), errors)
    }

    #[zbus(signal)]
    pub(crate) async fn layout_updated(
        emitter: &zbus::object_server::SignalEmitter<'_>,
        revision: u32,
        parent: i32,
    ) -> zbus::Result<()>;
}

fn text(value: &str) -> OwnedVariant {
    OwnedVariant::from(Str::from(value).to_owned())
}

async fn verify_desktop_caller(bus: &Connection, header: &Header<'_>) -> fdo::Result<()> {
    let denied =
        || fdo::Error::AccessDenied("menu activation requires a desktop caller".to_owned());
    let sender = header.sender().ok_or_else(denied)?;
    let dbus = DBusProxy::new(bus).await.map_err(|_| denied())?;
    let pid = dbus
        .get_connection_unix_process_id(sender.clone().into())
        .await
        .map_err(|_| denied())?;
    let chain = OsPeerReader
        .read_parent_chain(pid, MAX_PARENT_CHAIN_DEPTH)
        .map_err(|_| denied())?;
    if ancestor_chain_indicates_agent_or_untrusted(&chain) {
        return Err(denied());
    }
    Ok(())
}
