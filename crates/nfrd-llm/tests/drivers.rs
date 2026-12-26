#[cfg(feature = "driver-api")]
mod api_tests {
    use nfrd_llm::api_driver::invoke_api;
    use nfrd_llm::config::{
        DataClass, Locality, ModelTier, ProviderSpec, TransportKind, VendorKind,
    };
    use nfrd_llm::policy::AssistRequest;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    fn serve_once(response: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        format!("http://{addr}/v1")
    }

    fn serve_once_capture(response: &'static str) -> (String, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let mut captured = Vec::new();
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            captured.extend_from_slice(&buf[..n]);
                            let text = String::from_utf8_lossy(&captured);
                            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                                let cl = head
                                    .lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        k.eq_ignore_ascii_case("content-length")
                                            .then(|| v.trim().parse::<usize>().ok())
                                            .flatten()
                                    })
                                    .unwrap_or(0);
                                if body.len() >= cl {
                                    break;
                                }
                            }
                        }
                    }
                }
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
            String::from_utf8_lossy(&captured).into_owned()
        });
        (format!("http://{addr}/v1"), handle)
    }

    fn base_provider(base_url: String) -> ProviderSpec {
        ProviderSpec {
            id: "local-api".into(),
            vendor: VendorKind::LocalOpenaiCompat,
            locality: Locality::Local,
            transport: TransportKind::Api,
            tier: ModelTier::Nano,
            max_classification: DataClass::Restricted,
            command: None,
            args: vec![],
            pass_env: vec![],
            base_url: Some(base_url),
            api_key_env: None,
            model: Some("test-model".into()),
            reasoning_effort: None,
            timeout_ms: Some(3000),
            max_output_tokens: Some(256),
        }
    }

    #[test]
    fn api_driver_parses_openai_compat_json_and_blocks_redirects() {
        let body = r#"{"choices":[{"message":{"content":"{\"entries\":[]}"}}],"usage":{"prompt_tokens":12,"completion_tokens":8}}"#;
        let ok_resp = Box::leak(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .into_boxed_str(),
        );
        let req = AssistRequest {
            service: "nfrd",
            capability: "nfrd.fact_distill",
            classification: DataClass::Internal,
            dossier_json: "{}",
            output_schema_id: "urn:nfrd:schema:v1:memory",
            max_output_tokens: 128,
        };
        let (url, handle) = serve_once_capture(ok_resp);
        let mut p = base_provider(url);
        p.reasoning_effort = Some("low".into());
        let res = invoke_api(&p, &req).unwrap();
        assert_eq!(res.raw_json, "{\"entries\":[]}");
        assert_eq!(res.input_tokens, 12);
        assert_eq!(res.output_tokens, 8);
        let captured = handle.join().unwrap();
        assert!(
            captured.contains("\"reasoning_effort\":\"low\""),
            "{captured}"
        );
        assert!(captured.contains("\\\"entries\\\""), "{captured}");

        let redirect_resp =
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/evil\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let err = invoke_api(&base_provider(serve_once(redirect_resp)), &req).unwrap_err();
        assert!(err.to_string().contains("http_status_302"), "{err}");
    }

    #[test]
    fn api_driver_reports_typed_transport_error_kind() {
        let req = AssistRequest {
            service: "nfrd",
            capability: "nfrd.fact_distill",
            classification: DataClass::Public,
            dossier_json: "{}",
            output_schema_id: "urn:nfrd:schema:v1:memory",
            max_output_tokens: 64,
        };
        let err = invoke_api(&base_provider("http://127.0.0.1:1/v1".into()), &req).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("http_transport_"), "{msg}");
        assert!(!msg.contains("http_transport_error"), "{msg}");
    }

    #[test]
    fn cloud_api_driver_fails_closed_when_key_env_missing() {
        let mut p = base_provider("http://127.0.0.1:1/v1".into());
        p.locality = Locality::Cloud;
        p.api_key_env = Some("NFRD_DEFINITELY_UNSET_API_KEY_TEST".into());
        let req = AssistRequest {
            service: "nfrd",
            capability: "nfrd.fact_distill",
            classification: DataClass::Public,
            dossier_json: "{}",
            output_schema_id: "urn:nfrd:schema:v1:memory",
            max_output_tokens: 64,
        };
        let err = invoke_api(&p, &req).unwrap_err();
        assert!(err.to_string().contains("missing_api_key_env"), "{err}");
    }
}

#[cfg(feature = "driver-cli")]
mod cli_tests {
    use nfrd_llm::cli_driver::{invoke_cli, should_scrub_env, vendor_cli_args};
    use nfrd_llm::config::{
        DataClass, Locality, ModelTier, ProviderSpec, TransportKind, VendorKind,
    };
    use nfrd_llm::policy::AssistRequest;

    fn cli_provider(vendor: VendorKind) -> ProviderSpec {
        ProviderSpec {
            id: "mock-cli".into(),
            vendor,
            locality: Locality::Cloud,
            transport: TransportKind::Cli,
            tier: ModelTier::Fast,
            max_classification: DataClass::Internal,
            command: Some("python3".into()),
            args: vec![
                "-c".into(),
                "import os, sys; _=sys.stdin.read(); print('{\"env_leaked\":' + ('true' if 'OPENAI_API_KEY' in os.environ else 'false') + '}')".into(),
            ],
            pass_env: vec![],
            base_url: None,
            api_key_env: None,
            model: None,
            reasoning_effort: None,
            timeout_ms: Some(3000),
            max_output_tokens: Some(128),
        }
    }

    #[test]
    fn vendor_cli_defaults_cover_in_house_stack() {
        for (vendor, expected) in [
            (VendorKind::Antigravity, "--no-tools"),
            (VendorKind::Junie, "--headless"),
            (VendorKind::Grok, "--no-tools"),
            (VendorKind::OpenAi, "exec"),
        ] {
            let mut p = cli_provider(vendor);
            p.args.clear();
            assert_eq!(vendor_cli_args(&p), vec![expected.to_string()]);
        }
        assert!(should_scrub_env("OPENAI_API_KEY"));
        assert!(should_scrub_env("XAI_API_KEY"));
        assert!(!should_scrub_env("PATH"));
    }

    #[test]
    fn cli_driver_scrubs_secrets_and_captures_bounded_json() {
        let req = AssistRequest {
            service: "nfrd",
            capability: "nfrd.fact_distill",
            classification: DataClass::Internal,
            dossier_json: "{\"friction\":1}",
            output_schema_id: "urn:nfrd:schema:v1:memory",
            max_output_tokens: 128,
        };
        let res = invoke_cli(&cli_provider(VendorKind::Antigravity), &req).unwrap();
        assert_eq!(res.raw_json.trim(), "{\"env_leaked\":false}");
    }
}
