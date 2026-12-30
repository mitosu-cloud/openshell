// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Authenticated negative-path client for the governance example smoke suite.

use std::fs::File;
use std::time::Duration;

use openshell_core::gateway_transport::{connect_tls, is_loopback_http_endpoint};
use openshell_core::jwt::SupervisorAuthBundle;
use openshell_core::proto::{
    GetSandboxConfigRequest, NetworkActivitySummary, PolicyChunk, SubmitPolicyAnalysisRequest,
    UpdateConfigRequest, open_shell_client::OpenShellClient,
};
use tonic::Code;
use tonic::metadata::AsciiMetadataValue;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::Endpoint;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let usage = "usage: governance-smoke-client <endpoint> <sandbox-name> \
        <supervisor-auth-bundle> [gateway-ca]";
    let endpoint = args.next().ok_or(usage)?;
    let sandbox_name = args.next().ok_or(usage)?;
    let auth_bundle_path = args.next().ok_or(usage)?;
    let gateway_ca = args.next();
    if args.next().is_some() {
        return Err(usage.into());
    }

    let channel = match gateway_ca {
        Some(ca) => connect_tls(&endpoint, None, &std::fs::read(ca)?, None).await?,
        None if is_loopback_http_endpoint(&endpoint) => {
            Endpoint::from_shared(endpoint)?
                .connect_timeout(Duration::from_secs(10))
                .connect()
                .await?
        }
        None => return Err("gateway requires HTTPS with an enrolled CA".into()),
    };
    let bundle: SupervisorAuthBundle = serde_json::from_reader(File::open(auth_bundle_path)?)?;
    bundle.validate()?;
    let bearer =
        AsciiMetadataValue::try_from(format!("Bearer {}", bundle.gateway_token.expose_secret()))?;
    let interceptor = move |mut request: tonic::Request<()>| {
        request
            .metadata_mut()
            .insert("authorization", bearer.clone());
        Ok(request)
    };
    let mut client = OpenShellClient::new(InterceptedService::new(channel, interceptor));
    let workspace = Some(openshell_core::proto::workspace_selector("default"));

    let before = client
        .get_sandbox_config(GetSandboxConfigRequest {
            name: sandbox_name.clone(),
            workspace_scope: None,
        })
        .await?
        .into_inner();
    let mut widened_policy = before
        .policy
        .clone()
        .ok_or("governed sandbox did not have an active policy")?;
    let mut added_rule = widened_policy
        .network_policies
        .values()
        .next()
        .cloned()
        .ok_or("governed policy did not contain a network rule to clone")?;
    added_rule.name = "sandbox-added".to_string();
    let endpoint_to_change = added_rule
        .endpoints
        .first_mut()
        .ok_or("governed policy network rule did not contain an endpoint")?;
    endpoint_to_change.host = "sandbox-added.example".to_string();
    widened_policy
        .network_policies
        .insert("sandbox_added".to_string(), added_rule.clone());

    let policy_result = client
        .update_config(UpdateConfigRequest {
            sandbox: sandbox_name.clone(),
            workspace_scope: workspace.clone(),
            policy: Some(widened_policy),
            ..Default::default()
        })
        .await;
    expect_permission_denied(policy_result, "unsigned sandbox policy widening")?;

    let proposal_result = client
        .submit_policy_analysis(SubmitPolicyAnalysisRequest {
            name: sandbox_name.clone(),
            workspace_scope: workspace.clone(),
            proposed_chunks: vec![PolicyChunk {
                rule_name: "sandbox_added".to_string(),
                proposed_rule: Some(added_rule),
                rationale: "authenticated governance bypass regression".to_string(),
                ..Default::default()
            }],
            analysis_mode: "agent_authored".to_string(),
            ..Default::default()
        })
        .await;
    expect_permission_denied(proposal_result, "sandbox-authored policy proposal")?;

    client
        .submit_policy_analysis(SubmitPolicyAnalysisRequest {
            name: sandbox_name.clone(),
            workspace_scope: workspace,
            network_activity_summaries: vec![NetworkActivitySummary {
                network_activity_count: 1,
                ..Default::default()
            }],
            analysis_mode: "activity".to_string(),
            ..Default::default()
        })
        .await
        .map_err(|status| format!("telemetry-only policy analysis was denied: {status}"))?;

    let after = client
        .get_sandbox_config(GetSandboxConfigRequest {
            name: sandbox_name,
            workspace_scope: None,
        })
        .await?
        .into_inner();
    if after.version != before.version || after.policy_hash != before.policy_hash {
        return Err(format!(
            "denied sandbox requests changed active policy: before version/hash={}/{}, after={}/{}",
            before.version, before.policy_hash, after.version, after.policy_hash
        )
        .into());
    }

    println!("authenticated governance bypasses denied; telemetry accepted; policy unchanged");
    Ok(())
}

fn expect_permission_denied<T>(
    result: Result<tonic::Response<T>, tonic::Status>,
    operation: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    match result {
        Err(status) if status.code() == Code::PermissionDenied => Ok(()),
        Err(status) => Err(format!(
            "{operation} failed with {}, expected permission denied: {}",
            status.code(),
            status.message()
        )
        .into()),
        Ok(_) => Err(format!("{operation} unexpectedly succeeded").into()),
    }
}
