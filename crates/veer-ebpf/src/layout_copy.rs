//! Hot-restart copy of a preserved map whose value layout the successor's
//! object grew (internal/app kernel_runtime_map_layout_copy_linux.go): the
//! entries go, zero-extended, into the successor's map of that role.
//!
//! The predecessor's programs keep running on the preserved map until the
//! successor attaches its own, so the copy is made twice: [`LayoutCopy::copy_into`]
//! after the collection loads, and [`LayoutCopy::catch_up`] after attach,
//! which applies what the predecessor changed in between to every entry the
//! successor's programs have not touched since the first pass.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::error::{Error, Result};
use crate::hotrestart::LayoutRule;
use crate::map::{Map, UpdateFlags};
use crate::spec::MapDescriptor;

/// kernelMapLayoutCopyResult.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CopyResult {
    pub copied: usize,
    pub added: usize,
    pub updated: usize,
    pub deleted: usize,
}

/// kernelMapLayoutCopy.
#[derive(Debug)]
pub struct LayoutCopy {
    /// The successor's map the entries go into.
    pub name: String,
    source: Option<Map>,
    banks: Vec<String>,
    pub key_size: u32,
    pub from_value_size: u32,
    pub to_value_size: u32,
    /// Each key the first pass wrote, with the FNV-64a of what it wrote.
    copied: HashMap<Vec<u8>, u64>,
}

/// Map.String(): `Type(name)#fd`.
fn map_label(map: &Map) -> String {
    format!("{}({})#{}", map.map_type(), map.name(), map.fd())
}

fn join(errs: Vec<Error>) -> Result<()> {
    if errs.is_empty() {
        return Ok(());
    }
    // errors.Join: one message per line.
    Err(Error::Msg(errs.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n")))
}

impl LayoutCopy {
    /// newKernelMapLayoutCopy.
    pub fn new(name: &str, source: Map, rule: LayoutRule, actual: MapDescriptor, desired: MapDescriptor) -> LayoutCopy {
        LayoutCopy {
            name: name.to_string(),
            source: Some(source),
            banks: rule.banks.iter().map(|s| s.to_string()).collect(),
            key_size: actual.key_size,
            from_value_size: actual.value_size,
            to_value_size: desired.value_size,
            copied: HashMap::new(),
        }
    }

    fn extend(&self, value: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; self.to_value_size as usize];
        let n = value.len().min(out.len());
        out[..n].copy_from_slice(&value[..n]);
        out
    }

    fn target<'a>(&self, maps: &'a BTreeMap<String, Map>) -> Result<&'a Map> {
        let dst = maps.get(&self.name).ok_or_else(|| Error::Msg(format!("the new collection has no {} map", self.name)))?;
        if dst.key_size() != self.key_size || dst.value_size() != self.to_value_size {
            return Err(Error::Msg(format!(
                "{} has key_size={} value_size={}, want {} and {}",
                self.name,
                dst.key_size(),
                dst.value_size(),
                self.key_size,
                self.to_value_size
            )));
        }
        Ok(dst)
    }

    fn source(&self) -> Result<&Map> {
        self.source.as_ref().ok_or_else(|| Error::Msg(format!("the preserved {} map is closed", self.name)))
    }

    /// copyInto: every preserved entry, zero-extended, into the successor's
    /// map. An iteration that keeps restarting is left to the second pass.
    pub fn copy_into(&mut self, maps: &BTreeMap<String, Map>) -> Result<CopyResult> {
        let mut result = CopyResult::default();
        let dst = self.target(maps)?;
        let source = self.source()?;
        let mut copied = HashMap::new();
        let mut key = vec![0u8; self.key_size as usize];
        let mut value = vec![0u8; self.from_value_size as usize];
        let mut iter = source.iterate();
        while iter.next_raw(&mut key, &mut value) {
            let extended = self.extend(&value);
            dst.update_raw(&key, &extended, UpdateFlags::ANY).map_err(|e| e.context(format!("copy an entry into {}", self.name)))?;
            copied.insert(key.clone(), veer_gocompat::hash::fnv64a(&extended));
        }
        result.copied = copied.len();
        let err = iter.into_err();
        self.copied = copied;
        if let Some(err) = err {
            if !err.is_iteration_aborted() {
                return Err(err.context(format!("read the preserved entries for {}", self.name)));
            }
        }
        Ok(result)
    }

    /// catchUp: brings the successor's map up to date once the
    /// predecessor's programs are detached. A key the successor created in
    /// any bank is the successor's, and so is an entry it changed since the
    /// first pass.
    pub fn catch_up(&self, maps: &BTreeMap<String, Map>) -> Result<CopyResult> {
        let mut result = CopyResult::default();
        let dst = self.target(maps)?;
        let source = self.source()?;
        let banks: Vec<&Map> = self.banks.iter().filter_map(|name| maps.get(name)).collect();
        let mut errs = Vec::new();
        let mut seen = HashSet::with_capacity(self.copied.len());
        let mut current = vec![0u8; self.to_value_size as usize];
        let mut key = vec![0u8; self.key_size as usize];
        let mut value = vec![0u8; self.from_value_size as usize];
        let mut iter = source.iterate();
        while iter.next_raw(&mut key, &mut value) {
            seen.insert(key.clone());
            let extended = self.extend(&value);
            let Some(&copied_hash) = self.copied.get(&key) else {
                match key_in_banks(&key, &banks) {
                    Err(err) => {
                        errs.push(err);
                        continue;
                    }
                    Ok(true) => continue,
                    Ok(false) => {}
                }
                match dst.update_raw(&key, &extended, UpdateFlags::NO_EXIST) {
                    Ok(()) => result.added += 1,
                    Err(err) if err.is_key_exist() => {}
                    Err(err) => errs.push(err.context(format!("add an entry to {}", self.name))),
                }
                continue;
            };
            if veer_gocompat::hash::fnv64a(&extended) == copied_hash {
                continue;
            }
            match self.untouched(dst, &key, copied_hash, &mut current) {
                Err(err) => {
                    errs.push(err);
                    continue;
                }
                Ok(false) => continue,
                Ok(true) => {}
            }
            match dst.update_raw(&key, &extended, UpdateFlags::EXIST) {
                Ok(()) => result.updated += 1,
                Err(err) if err.is_key_not_exist() => {}
                Err(err) => errs.push(err.context(format!("update an entry of {}", self.name))),
            }
        }
        if let Some(err) = iter.into_err() {
            errs.push(err.context(format!("read the preserved entries for {}", self.name)));
            return join(errs).map(|_| result);
        }
        // Entries the predecessor closed after the first pass.
        let mut gone: Vec<&Vec<u8>> = self.copied.keys().filter(|k| !seen.contains(*k)).collect();
        gone.sort();
        for k in gone {
            match self.untouched(dst, k, self.copied[k], &mut current) {
                Err(err) => {
                    errs.push(err);
                    continue;
                }
                Ok(false) => continue,
                Ok(true) => {}
            }
            match dst.delete_raw(k) {
                Ok(()) => result.deleted += 1,
                Err(err) if err.is_key_not_exist() => result.deleted += 1,
                Err(err) => errs.push(err.context(format!("delete a closed entry from {}", self.name))),
            }
        }
        join(errs).map(|_| result)
    }

    /// untouched: dst still holds what the first pass wrote for key.
    fn untouched(&self, dst: &Map, key: &[u8], copied_hash: u64, buf: &mut [u8]) -> Result<bool> {
        match dst.lookup_raw(key, buf) {
            Ok(()) => Ok(veer_gocompat::hash::fnv64a(buf) == copied_hash),
            Err(err) if err.is_key_not_exist() => Ok(false),
            Err(err) => Err(err.context(format!("read an entry of {}", self.name))),
        }
    }

    /// close: lets the preserved map go.
    pub fn close(&mut self) {
        self.source = None;
    }
}

fn key_in_banks(key: &[u8], banks: &[&Map]) -> Result<bool> {
    for bank in banks {
        let mut buf = vec![0u8; bank.full_value_size()];
        match bank.lookup_raw(key, &mut buf) {
            Ok(()) => return Ok(true),
            Err(err) if err.is_key_not_exist() => {}
            Err(err) => return Err(err.context(format!("look up a key in {}", map_label(bank)))),
        }
    }
    Ok(false)
}
