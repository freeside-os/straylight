use super::framing::{
    MAX_REPLY_FRAME_BYTES, PROTOCOL_VERSION, VarlinkReply, VarlinkRequest, read_message_with_limit,
    send_fd, write_message,
};
use super::types::{
    GenerationDiffResult, GenerationListResult, HelloInfo, ListPackagesResult, LocalImportResult,
    NameResult, PinResult, ProgressEvent, PruneResult, RestoreResult, RollbackResult,
    SearchPackagesResult, ShowPackageResult, StatusResult, SyncResult,
};
use std::io::BufReader;
use std::os::fd::BorrowedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

pub struct VarlinkClient {
    stream: UnixStream,
    reader: BufReader<UnixStream>,
}

impl VarlinkClient {
    pub fn connect(socket_path: &Path) -> Result<Self, String> {
        let stream = UnixStream::connect(socket_path).map_err(|e| {
            format!(
                "Failed to connect to straylightd at {} ({}). Is straylightd.socket active?",
                socket_path.display(),
                e
            )
        })?;
        let reader_stream = stream
            .try_clone()
            .map_err(|e| format!("Failed to clone Varlink stream: {}", e))?;
        let mut client = Self {
            stream,
            reader: BufReader::new(reader_stream),
        };
        client.hello("straylight", env!("CARGO_PKG_VERSION"))?;
        Ok(client)
    }

    fn call_raw(
        &mut self,
        method: &str,
        parameters: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let req = VarlinkRequest {
            method: method.to_string(),
            parameters,
            more: false,
            oneway: false,
        };
        write_message(&mut self.stream, &req)?;

        let reply: VarlinkReply = read_message_with_limit(&mut self.reader, MAX_REPLY_FRAME_BYTES)?
            .ok_or_else(|| "Connection closed by straylightd".to_string())?;
        if let Some(err) = reply.error {
            let msg = reply
                .parameters
                .as_ref()
                .and_then(|p| p.get("message"))
                .and_then(|v| v.as_str())
                .unwrap_or(&err);
            return Err(format!("{}: {}", err, msg));
        }
        Ok(reply.parameters.unwrap_or(serde_json::Value::Null))
    }

    pub fn hello(&mut self, client_name: &str, client_version: &str) -> Result<HelloInfo, String> {
        let val = self.call_raw(
            "org.freeside.straylight.Hello",
            serde_json::json!({
                "client_name": client_name,
                "client_version": client_version,
                "protocol_version": PROTOCOL_VERSION,
            }),
        )?;
        let info_val = val.get("info").cloned().unwrap_or(val);
        serde_json::from_value(info_val).map_err(|e| format!("Invalid HelloInfo: {}", e))
    }

    pub fn status(&mut self) -> Result<StatusResult, String> {
        self.status_with_refresh(false)
    }

    pub fn status_with_refresh(&mut self, refresh: bool) -> Result<StatusResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.Status",
            serde_json::json!({ "refresh": refresh }),
        )?;
        let status_val = val.get("status").cloned().unwrap_or(val);
        serde_json::from_value(status_val).map_err(|e| format!("Invalid StatusResult: {}", e))
    }

    pub fn add_packages(&mut self, packages: &[String]) -> Result<Vec<String>, String> {
        let val = self.call_raw(
            "org.freeside.straylight.AddPackages",
            serde_json::json!({ "packages": packages }),
        )?;
        let apps_val = val.get("apps").cloned().unwrap_or(serde_json::json!([]));
        serde_json::from_value(apps_val).map_err(|e| format!("Invalid apps list: {}", e))
    }

    pub fn remove_packages(&mut self, packages: &[String]) -> Result<Vec<String>, String> {
        let val = self.call_raw(
            "org.freeside.straylight.RemovePackages",
            serde_json::json!({ "packages": packages }),
        )?;
        let apps_val = val.get("apps").cloned().unwrap_or(serde_json::json!([]));
        serde_json::from_value(apps_val).map_err(|e| format!("Invalid apps list: {}", e))
    }

    pub fn sync<F: FnMut(ProgressEvent)>(
        &mut self,
        dry_run: bool,
        on_progress: F,
    ) -> Result<SyncResult, String> {
        self.sync_with_changes(dry_run, &[], &[], on_progress)
    }

    pub fn sync_with_changes<F: FnMut(ProgressEvent)>(
        &mut self,
        dry_run: bool,
        add_packages: &[String],
        remove_packages: &[String],
        on_progress: F,
    ) -> Result<SyncResult, String> {
        self.sync_with_options(dry_run, add_packages, remove_packages, None, on_progress)
    }

    pub fn sync_with_options<F: FnMut(ProgressEvent)>(
        &mut self,
        dry_run: bool,
        add_packages: &[String],
        remove_packages: &[String],
        name: Option<&str>,
        mut on_progress: F,
    ) -> Result<SyncResult, String> {
        let req = VarlinkRequest {
            method: "org.freeside.straylight.Sync".to_string(),
            parameters: serde_json::json!({
                "dry_run": dry_run,
                "add_packages": add_packages,
                "remove_packages": remove_packages,
                "name": name,
            }),
            more: true,
            oneway: false,
        };
        write_message(&mut self.stream, &req)?;

        loop {
            let reply: VarlinkReply =
                read_message_with_limit(&mut self.reader, MAX_REPLY_FRAME_BYTES)?
                    .ok_or_else(|| "Connection closed by straylightd during Sync".to_string())?;
            if let Some(err) = reply.error {
                let msg = reply
                    .parameters
                    .as_ref()
                    .and_then(|p| p.get("message"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(&err);
                return Err(format!("{}: {}", err, msg));
            }
            let params = reply.parameters.unwrap_or(serde_json::Value::Null);
            if let Some(ev_val) = params.get("event").filter(|v| !v.is_null())
                && let Ok(ev) = serde_json::from_value::<ProgressEvent>(ev_val.clone())
            {
                on_progress(ev);
            }
            if reply.continues != Some(true) {
                let res_val = params.get("result").cloned().unwrap_or(params);
                return serde_json::from_value(res_val)
                    .map_err(|e| format!("Invalid SyncResult: {}", e));
            }
        }
    }

    pub fn restore<F: FnMut(ProgressEvent)>(
        &mut self,
        check: bool,
        mut on_progress: F,
    ) -> Result<RestoreResult, String> {
        let req = VarlinkRequest {
            method: "org.freeside.straylight.Restore".to_string(),
            parameters: serde_json::json!({
                "check": check,
            }),
            more: true,
            oneway: false,
        };
        write_message(&mut self.stream, &req)?;

        loop {
            let reply: VarlinkReply =
                read_message_with_limit(&mut self.reader, MAX_REPLY_FRAME_BYTES)?
                    .ok_or_else(|| "Connection closed by straylightd during Restore".to_string())?;
            if let Some(err) = reply.error {
                let msg = reply
                    .parameters
                    .as_ref()
                    .and_then(|p| p.get("message"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(&err);
                return Err(format!("{}: {}", err, msg));
            }
            let params = reply.parameters.unwrap_or(serde_json::Value::Null);
            if let Some(ev_val) = params.get("event").filter(|v| !v.is_null())
                && let Ok(ev) = serde_json::from_value::<ProgressEvent>(ev_val.clone())
            {
                on_progress(ev);
            }
            if reply.continues != Some(true) {
                let res_val = params.get("result").cloned().unwrap_or(params);
                return serde_json::from_value(res_val)
                    .map_err(|e| format!("Invalid RestoreResult: {}", e));
            }
        }
    }

    pub fn prune(&mut self, keep: u64, recover_only: bool) -> Result<PruneResult, String> {
        self.prune_with_options(Some(keep), recover_only, false, None, false)
    }

    pub fn prune_with_options(
        &mut self,
        keep: Option<u64>,
        recover_only: bool,
        dry_run: bool,
        older_than_secs: Option<u64>,
        clean_cache: bool,
    ) -> Result<PruneResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.Prune",
            serde_json::json!({
                "keep": keep,
                "recover_only": recover_only,
                "dry_run": dry_run,
                "older_than_secs": older_than_secs,
                "clean_cache": clean_cache,
            }),
        )?;
        serde_json::from_value(val).map_err(|e| format!("Invalid PruneResult: {}", e))
    }

    pub fn list_generations(&mut self) -> Result<GenerationListResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.ListGenerations",
            serde_json::json!({}),
        )?;
        let res_val = val.get("result").cloned().unwrap_or(val);
        serde_json::from_value(res_val).map_err(|e| format!("Invalid GenerationListResult: {}", e))
    }

    pub fn diff_generations(
        &mut self,
        from: &str,
        to: Option<&str>,
    ) -> Result<GenerationDiffResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.DiffGenerations",
            serde_json::json!({ "from": from, "to": to }),
        )?;
        let diff_val = val.get("diff").cloned().unwrap_or(val);
        serde_json::from_value(diff_val).map_err(|e| format!("Invalid GenerationDiffResult: {}", e))
    }

    pub fn pin_generation(&mut self, generation: &str, pinned: bool) -> Result<PinResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.PinGeneration",
            serde_json::json!({ "generation": generation, "pinned": pinned }),
        )?;
        let res_val = val.get("result").cloned().unwrap_or(val);
        serde_json::from_value(res_val).map_err(|e| format!("Invalid PinResult: {}", e))
    }

    pub fn name_generation(
        &mut self,
        generation: &str,
        name: Option<&str>,
    ) -> Result<NameResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.NameGeneration",
            serde_json::json!({ "generation": generation, "name": name }),
        )?;
        let res_val = val.get("result").cloned().unwrap_or(val);
        serde_json::from_value(res_val).map_err(|e| format!("Invalid NameResult: {}", e))
    }

    pub fn remove_generations(
        &mut self,
        generations: &[String],
        dry_run: bool,
    ) -> Result<PruneResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.RemoveGenerations",
            serde_json::json!({ "generations": generations, "dry_run": dry_run }),
        )?;
        let res_val = val.get("result").cloned().unwrap_or(val);
        serde_json::from_value(res_val).map_err(|e| format!("Invalid PruneResult: {}", e))
    }

    pub fn rollback_generation(
        &mut self,
        generation: Option<&str>,
    ) -> Result<RollbackResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.RollbackGeneration",
            serde_json::json!({ "generation": generation }),
        )?;
        let res_val = val.get("result").cloned().unwrap_or(val);
        serde_json::from_value(res_val).map_err(|e| format!("Invalid RollbackResult: {}", e))
    }

    pub fn import_local_package(
        &mut self,
        filename: &str,
        fd: BorrowedFd<'_>,
    ) -> Result<LocalImportResult, String> {
        let req = VarlinkRequest {
            method: "org.freeside.straylight.ImportLocalPackage".to_string(),
            parameters: serde_json::json!({ "filename": filename }),
            more: true,
            oneway: false,
        };
        write_message(&mut self.stream, &req)?;

        // Wait for daemon authorization + ready-for-fd signal
        let ready_reply: VarlinkReply =
            read_message_with_limit(&mut self.reader, MAX_REPLY_FRAME_BYTES)?.ok_or_else(|| {
                "Connection closed by straylightd during ImportLocalPackage".to_string()
            })?;
        if let Some(err) = ready_reply.error {
            let msg = ready_reply
                .parameters
                .as_ref()
                .and_then(|p| p.get("message"))
                .and_then(|v| v.as_str())
                .unwrap_or(&err);
            return Err(format!("{}: {}", err, msg));
        }

        send_fd(&self.stream, fd)?;

        let final_reply: VarlinkReply =
            read_message_with_limit(&mut self.reader, MAX_REPLY_FRAME_BYTES)?
                .ok_or_else(|| "Connection closed by straylightd after FD transfer".to_string())?;
        if let Some(err) = final_reply.error {
            let msg = final_reply
                .parameters
                .as_ref()
                .and_then(|p| p.get("message"))
                .and_then(|v| v.as_str())
                .unwrap_or(&err);
            return Err(format!("{}: {}", err, msg));
        }
        let params = final_reply.parameters.unwrap_or(serde_json::Value::Null);
        let imp_val = params.get("imported").cloned().unwrap_or(params);
        serde_json::from_value(imp_val).map_err(|e| format!("Invalid LocalImportResult: {}", e))
    }

    pub fn search_packages(
        &mut self,
        queries: &[String],
        group: Option<&str>,
        refresh: bool,
        offline: bool,
    ) -> Result<SearchPackagesResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.SearchPackages",
            serde_json::json!({
                "queries": queries,
                "group": group,
                "refresh": refresh,
                "offline": offline,
            }),
        )?;
        let res_val = val.get("result").cloned().unwrap_or(val);
        serde_json::from_value(res_val).map_err(|e| format!("Invalid SearchPackagesResult: {}", e))
    }

    pub fn list_packages(
        &mut self,
        explicit: bool,
        local: bool,
        upgradable: bool,
        generation: Option<&str>,
        refresh: bool,
        offline: bool,
    ) -> Result<ListPackagesResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.ListPackages",
            serde_json::json!({
                "explicit": explicit,
                "local": local,
                "upgradable": upgradable,
                "generation": generation,
                "refresh": refresh,
                "offline": offline,
            }),
        )?;
        let res_val = val.get("result").cloned().unwrap_or(val);
        serde_json::from_value(res_val).map_err(|e| format!("Invalid ListPackagesResult: {}", e))
    }

    pub fn show_package(
        &mut self,
        name: &str,
        files: bool,
        generation: Option<&str>,
        refresh: bool,
        offline: bool,
    ) -> Result<ShowPackageResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.ShowPackage",
            serde_json::json!({
                "name": name,
                "files": files,
                "generation": generation,
                "refresh": refresh,
                "offline": offline,
            }),
        )?;
        let res_val = val.get("result").cloned().unwrap_or(val);
        serde_json::from_value(res_val).map_err(|e| format!("Invalid ShowPackageResult: {}", e))
    }
}

#[cfg(test)]
mod tests {
    use super::super::framing::{
        INTERFACE_DESCRIPTION, MAX_REQUEST_FRAME_BYTES, ok_reply, read_message,
    };
    use super::super::types::PendingChanges;
    use super::*;
    use std::io::Write;
    use std::os::unix::net::UnixListener;

    #[test]
    fn test_varlink_framing_roundtrip_over_unix_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("test.sock");

        let listener = UnixListener::bind(&sock_path).unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let reader_stream = stream.try_clone().unwrap();
            let mut reader = BufReader::new(&reader_stream);
            // Hello
            let req1: VarlinkRequest = read_message(&mut reader).unwrap().unwrap();
            assert_eq!(req1.method, "org.freeside.straylight.Hello");
            let info = HelloInfo {
                server_version: "0.1.0".to_string(),
                protocol_version: PROTOCOL_VERSION,
                capabilities: vec!["sync".to_string()],
            };
            write_message(
                &mut stream,
                &ok_reply(serde_json::json!({ "info": info }), false),
            )
            .unwrap();

            // Streaming Sync
            let req2: VarlinkRequest = read_message(&mut reader).unwrap().unwrap();
            assert_eq!(req2.method, "org.freeside.straylight.Sync");
            assert!(req2.more);
            write_message(
                &mut stream,
                &ok_reply(
                    serde_json::json!({
                        "event": ProgressEvent {
                            phase: "fetch".to_string(),
                            message: "checking channel".to_string(),
                            current: Some(1),
                            total: Some(2),
                        }
                    }),
                    true,
                ),
            )
            .unwrap();
            write_message(
                &mut stream,
                &ok_reply(
                    serde_json::json!({
                        "result": SyncResult {
                            changed: true,
                            generation: Some("@rootfs_1_abcd1234".to_string()),
                            tree: "abcd1234".to_string(),
                            installed: vec!["kitty".to_string()],
                            removed: vec![],
                            updated: vec![],
                            uki_updated: false,
                            reboot_required: true,
                            branch: Some("main".to_string()),
                            profile: Some("core".to_string()),
                            previous_tree: None,
                            previous_profile: None,
                            previous_branch: None,
                            installed_details: vec![],
                            updated_details: vec![],
                            removed_details: vec![],
                            download_bytes: 0,
                            download_packages: 0,
                            cached_packages: 0,
                            generation_name: None,
                            auto_pruned: None,
                        }
                    }),
                    false,
                ),
            )
            .unwrap();
        });

        let mut client = VarlinkClient::connect(&sock_path).unwrap();
        let mut events = Vec::new();
        let res = client.sync(false, |ev| events.push(ev)).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].phase, "fetch");
        assert!(res.changed);
        assert_eq!(res.generation.as_deref(), Some("@rootfs_1_abcd1234"));

        handle.join().unwrap();
    }

    #[test]
    fn test_interface_description_declares_methods_and_errors() {
        assert!(INTERFACE_DESCRIPTION.contains("interface org.freeside.straylight"));
        for method in [
            "method Hello(",
            "method Status(",
            "method AddPackages(",
            "method RemovePackages(",
            "method Sync(",
            "method Restore(",
            "method Prune(",
            "method ListGenerations(",
            "method DiffGenerations(",
            "method PinGeneration(",
            "method NameGeneration(",
            "method RemoveGenerations(",
            "method RollbackGeneration(",
            "method SearchPackages(",
            "method ListPackages(",
            "method ShowPackage(",
        ] {
            assert!(
                INTERFACE_DESCRIPTION.contains(method),
                "missing method {}",
                method
            );
        }
        for err in [
            "error IncompatibleProtocol",
            "error Unauthorized",
            "error SyncInProgress",
            "error NetworkError",
            "error IntegrityError",
            "error TransactionFailed",
        ] {
            assert!(INTERFACE_DESCRIPTION.contains(err), "missing error {}", err);
        }
    }

    #[test]
    fn test_read_message_rejects_oversized_frame() {
        let (mut writer, reader_sock) = UnixStream::pair().unwrap();
        let oversized = vec![b'a'; MAX_REQUEST_FRAME_BYTES + 128];
        writer.write_all(&oversized).unwrap();
        writer.write_all(&[0]).unwrap();
        drop(writer);

        let mut reader = BufReader::new(&reader_sock);
        let err = read_message::<_, VarlinkRequest>(&mut reader).unwrap_err();
        assert!(err.contains("exceeded maximum size"));
    }

    #[test]
    fn test_asymmetric_reply_frame_allows_large_replies() {
        let (mut writer, reader_sock) = UnixStream::pair().unwrap();
        let large_desc = "x".repeat(MAX_REQUEST_FRAME_BYTES + 1024);
        let reply = ok_reply(
            serde_json::json!({
                "result": ShowPackageResult {
                    name: "bigpkg".to_string(),
                    description: Some(large_desc.clone()),
                    ..Default::default()
                }
            }),
            false,
        );
        let mut frame = serde_json::to_vec(&reply).unwrap();
        frame.push(0);
        assert!(frame.len() > MAX_REQUEST_FRAME_BYTES);
        std::thread::spawn(move || {
            writer.write_all(&frame).unwrap();
        });

        let mut reader = BufReader::new(&reader_sock);
        let decoded: VarlinkReply = read_message_with_limit(&mut reader, MAX_REPLY_FRAME_BYTES)
            .unwrap()
            .unwrap();
        let res: ShowPackageResult =
            serde_json::from_value(decoded.parameters.unwrap().get("result").unwrap().clone())
                .unwrap();
        assert_eq!(res.name, "bigpkg");
        assert_eq!(res.description.as_deref(), Some(large_desc.as_str()));
    }

    #[test]
    fn test_persistent_bufreader_preserves_coalesced_frames() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("coalesce.sock");

        let listener = UnixListener::bind(&sock_path).unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let reader_stream = stream.try_clone().unwrap();
            let mut reader = BufReader::new(&reader_stream);

            let _hello: VarlinkRequest = read_message(&mut reader).unwrap().unwrap();
            let info = HelloInfo {
                server_version: "1.0.0".to_string(),
                protocol_version: PROTOCOL_VERSION,
                capabilities: vec![],
            };
            // Coalesce Hello reply + next Status reply into a single write_all
            let mut frame1 =
                serde_json::to_vec(&ok_reply(serde_json::json!({ "info": info }), false)).unwrap();
            frame1.push(0);
            let mut frame2 = serde_json::to_vec(&ok_reply(
                serde_json::json!({
                    "status": StatusResult {
                        active_subvolume: "@rootfs_gen0".to_string(),
                        active_label: None,
                        active_tree: "t0".to_string(),
                        active_profile: "core".to_string(),
                        desired_profile: "core".to_string(),
                        pinned_tree: None,
                        desired_apps: vec![],
                        drift_detected: false,
                        pending_subvolume: None,
                        pending_label: None,
                        pending_tree: None,
                        pending_profile: None,
                        reboot_required: false,
                        active_branch: "main".to_string(),
                        active_synced_at: None,
                        active_package_count: 0,
                        pending_branch: None,
                        pending_synced_at: None,
                        pending_package_count: None,
                        pending_gen_added: vec![],
                        pending_gen_updated: vec![],
                        pending_gen_removed: vec![],
                        repo: None,
                        pending_changes: PendingChanges::default(),
                        update_available: false,
                    }
                }),
                false,
            ))
            .unwrap();
            frame2.push(0);
            stream.write_all(&frame1).unwrap();
            stream.flush().unwrap();

            let _status_req: VarlinkRequest = read_message(&mut reader).unwrap().unwrap();
            stream.write_all(&frame2).unwrap();
            stream.flush().unwrap();
        });

        let mut client = VarlinkClient::connect(&sock_path).unwrap();
        let st = client.status().unwrap();
        assert_eq!(st.active_subvolume, "@rootfs_gen0");
        handle.join().unwrap();
    }
}
