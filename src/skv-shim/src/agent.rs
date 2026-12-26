use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncWrite};

use crate::client::{AgentClient, ClientError};
use crate::logging;
use crate::protocol::{
    AgentRequest, DecodeError, decode_request, failure_response, identities_answer, key_algorithm,
    read_frame, sign_response, success_response, valid_sign_flags, verify_signature, write_frame,
};

struct LocalBinding {
    id: String,
    expires_at: u64,
}

struct KeyDetails {
    key_id: String,
    comment: String,
}

fn expired(expires_at: u64) -> bool {
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return true;
    };
    now.as_secs() >= expires_at
}

fn key_label(key_blob: &[u8], details: Option<&KeyDetails>) -> String {
    let algorithm = key_algorithm(key_blob).unwrap_or("unknown");
    let fingerprint = logging::key_fingerprint(key_blob);
    match details {
        Some(details) => format!(
            "algorithm={algorithm} fingerprint={fingerprint} key_id={} comment={}",
            logging::safe_text(&details.key_id),
            logging::safe_text(&details.comment)
        ),
        None => format!("algorithm={algorithm} fingerprint={fingerprint}"),
    }
}

pub(crate) async fn handle_connection<S>(
    mut stream: S,
    client: Arc<AgentClient>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut session = Session::default();
    while let Some(payload) = read_frame(&mut stream).await? {
        let response = session.respond(&payload, &client).await;
        write_frame(&mut stream, &response).await?;
    }
    Ok(())
}

// A legacy Pageant message has no connection on which to bind a session.
#[cfg(windows)]
pub(crate) async fn pageant_request(payload: &[u8], client: Arc<AgentClient>) -> Vec<u8> {
    use crate::protocol::{SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENTC_SIGN_REQUEST};

    match payload {
        [SSH_AGENTC_REQUEST_IDENTITIES | SSH_AGENTC_SIGN_REQUEST, ..] => {
            Session::default().respond(payload, &client).await
        }
        _ => failure_response(),
    }
}

#[derive(Default)]
struct Session {
    binding: Option<LocalBinding>,
    bind_attempted: bool,
    known_keys: HashMap<Vec<u8>, KeyDetails>,
}

impl Session {
    async fn respond(&mut self, payload: &[u8], client: &AgentClient) -> Vec<u8> {
        match decode_request(payload) {
            Ok(AgentRequest::RequestIdentities) => match client.list_keys().await {
                Ok(keys) => {
                    self.known_keys.clear();
                    for key in &keys {
                        self.known_keys.insert(
                            key.key_blob.clone(),
                            KeyDetails {
                                key_id: key.key_id.clone(),
                                comment: key.comment.clone(),
                            },
                        );
                    }
                    sfo_log::info!(
                        target: "skv_shim",
                        "event=identities result=success count={}",
                        keys.len()
                    );
                    identities_answer(&keys)
                }
                Err(error) => {
                    sfo_log::warn!(
                        target: "skv_shim",
                        "event=identities result=failure {}",
                        error.log_fields()
                    );
                    failure_response()
                }
            },
            Ok(AgentRequest::SessionBind {
                host_key,
                session_id,
                signature,
                is_forwarding,
            }) => {
                self.bind_attempted = true;
                if self.binding
                    .as_ref()
                    .is_some_and(|active| !expired(active.expires_at))
                {
                    sfo_log::warn!(
                        target: "skv_shim",
                        "event=session_bind result=failure forwarding={is_forwarding} reason=binding_already_active"
                    );
                    failure_response()
                } else {
                    self.binding = None;
                    match client
                        .bind(&host_key, &session_id, &signature, is_forwarding)
                        .await
                    {
                        Ok(created) => {
                            self.binding = Some(LocalBinding {
                                id: created.id,
                                expires_at: created.expires_at,
                            });
                            sfo_log::info!(
                                target: "skv_shim",
                                "event=session_bind result=success forwarding={is_forwarding}"
                            );
                            success_response()
                        }
                        Err(error) => {
                            sfo_log::warn!(
                                target: "skv_shim",
                                "event=session_bind result=failure forwarding={is_forwarding} {}",
                                error.log_fields()
                            );
                            failure_response()
                        }
                    }
                }
            }
            Ok(AgentRequest::Sign {
                key_blob,
                data,
                flags,
            }) => {
                let label = key_label(&key_blob, self.known_keys.get(&key_blob));
                let binding_expired = self.binding
                    .as_ref()
                    .is_some_and(|active| expired(active.expires_at));
                let mode = if self.binding
                    .as_ref()
                    .is_some_and(|active| !expired(active.expires_at))
                    || self.bind_attempted
                {
                    "bound"
                } else {
                    "unbound"
                };
                if !valid_sign_flags(&key_blob, flags) {
                    sfo_log::warn!(
                        target: "skv_shim",
                        "event=sign result=failure mode={mode} key={label} flags={flags} reason=invalid_sign_flags"
                    );
                    failure_response()
                } else {
                    let active_id = match &self.binding {
                        Some(active) if !expired(active.expires_at) => Some(active.id.clone()),
                        _ => {
                            self.binding = None;
                            None
                        }
                    };
                    if let Some(active_id) = active_id {
                        match client.sign(Some(&active_id), &key_blob, &data, flags).await {
                            Ok(signature) if verify_signature(&key_blob, &data, &signature, flags) => {
                                sfo_log::info!(
                                    target: "skv_shim",
                                    "event=sign result=success mode=bound key={label} flags={flags}"
                                );
                                sign_response(&signature)
                            }
                            Ok(_) => {
                                sfo_log::warn!(
                                    target: "skv_shim",
                                    "event=sign result=failure mode=bound key={label} flags={flags} reason=signature_verification_failed"
                                );
                                failure_response()
                            }
                            Err(error) => {
                                sfo_log::warn!(
                                    target: "skv_shim",
                                    "event=sign result=failure mode=bound key={label} flags={flags} {}",
                                    error.log_fields()
                                );
                                if matches!(
                                    error,
                                    ClientError::Transport
                                        | ClientError::InvalidResponse
                                        | ClientError::ResponseTooLarge
                                ) {
                                    self.binding = None;
                                }
                                failure_response()
                            }
                        }
                    } else if self.bind_attempted {
                        let reason = if binding_expired {
                            "binding_expired"
                        } else {
                            "no_active_binding"
                        };
                        sfo_log::warn!(
                            target: "skv_shim",
                            "event=sign result=failure mode=bound key={label} flags={flags} reason={reason}"
                        );
                        failure_response()
                    } else {
                        match client.sign(None, &key_blob, &data, flags).await {
                            Ok(signature) if verify_signature(&key_blob, &data, &signature, flags) => {
                                sfo_log::info!(
                                    target: "skv_shim",
                                    "event=sign result=success mode=unbound key={label} flags={flags}"
                                );
                                sign_response(&signature)
                            }
                            Ok(_) => {
                                sfo_log::warn!(
                                    target: "skv_shim",
                                    "event=sign result=failure mode=unbound key={label} flags={flags} reason=signature_verification_failed"
                                );
                                failure_response()
                            }
                            Err(error) => {
                                sfo_log::warn!(
                                    target: "skv_shim",
                                    "event=sign result=failure mode=unbound key={label} flags={flags} {}",
                                    error.log_fields()
                                );
                                failure_response()
                            }
                        }
                    }
                }
            }
            Err(error) => {
                let reason = match error {
                    DecodeError::Unsupported => "unsupported_request",
                    DecodeError::Malformed => {
                        self.bind_attempted |= crate::protocol::is_session_bind(payload);
                        "malformed_request"
                    }
                };
                sfo_log::warn!(
                    target: "skv_shim",
                    "event=request result=failure reason={reason}"
                );
                failure_response()
            }
        }
    }
}
