//! Resource route registration and handlers.
//!
//! Every handler authorizes the operation through the resource policy before
//! touching the database, and every route is protected by the panel's
//! [`PanelAuth`](crate::auth::PanelAuth) extractor when login is enabled.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Extension, Path, Query};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Form;
use loco_rs::app::AppContext;
use loco_rs::controller::views::ViewRenderer;
use loco_rs::prelude::*;
use serde::Deserialize;
use tower_http::timeout::TimeoutLayer;

use crate::audit::{Audit, AuditAction, AuditEvent, AuditOutcome};
use crate::auth::PanelAuth;
use crate::context::PanelContext;
use crate::error::{AdminError, AdminResult};
use crate::page::PageOps;
use crate::panel::PanelConfig;
use crate::resource::{
    Action, FieldError, FieldKind, FieldView, FormInput, FormOutcome, FormValues, HasOneConfigView,
    OptionView, RecordView, RepeaterCellView, RepeaterRowView, ResourceOps,
};
use crate::upload::{AdminForm, UploadType, UploadedFile};
use crate::views;

/// State shared by every route of one mounted resource.
#[derive(Clone)]
pub struct ResourceState {
    /// Panel the resource belongs to.
    pub panel: Arc<PanelConfig>,
    /// The resource itself.
    pub resource: Arc<dyn ResourceOps>,
    /// Audit hook for mutations.
    pub audit: Arc<dyn Audit>,
    /// Whether the panel login page (and its logout route) is enabled.
    pub login_enabled: bool,
}

impl ResourceState {
    /// Base URL of the resource (`/admin/users`).
    fn base_url(&self) -> String {
        format!("{}/{}", self.panel.path, self.resource.slug())
    }

    /// Logout URL for the layout, when the panel login page is enabled.
    fn logout_url(&self) -> Option<String> {
        self.login_enabled
            .then(|| format!("{}/logout", self.panel.path))
    }

    /// Render the declared fields with submitted/current values and errors.
    fn merge_fields(
        fields: Vec<FieldView>,
        values: &FormValues,
        errors: &[FieldError],
    ) -> Vec<FieldView> {
        fields
            .into_iter()
            .map(|mut field| {
                if let Some(value) = values.single.get(&field.name) {
                    field.value = Some(value.clone());
                    field.checked = matches!(value.as_str(), "1" | "true" | "on");
                }
                if field.kind == FieldKind::MultiSelect {
                    field.values = values.multi.get(&field.name).cloned().unwrap_or_default();
                }
                if field.kind == FieldKind::Repeater {
                    field.rows = repeater_rows_view(&field, values, errors);
                }
                // Secrets are never echoed back.
                if field.kind == crate::resource::FieldKind::Password {
                    field.value = None;
                }
                // Native date/time inputs only accept their exact value
                // format; stored display values are normalized for them.
                field.value = match (field.kind, field.value.take()) {
                    (FieldKind::Date, Some(value)) => Some(
                        value
                            .split([' ', 'T'])
                            .next()
                            .unwrap_or_default()
                            .to_string(),
                    ),
                    (FieldKind::DateTimeLocal, Some(value)) => Some(
                        value
                            .replacen(' ', "T", 1)
                            .chars()
                            .take(16)
                            .collect::<String>(),
                    ),
                    (FieldKind::Time, Some(value)) => {
                        Some(value.chars().take(5).collect::<String>())
                    }
                    (_, value) => value,
                }
                .filter(|value| !value.is_empty());
                field.error = errors
                    .iter()
                    .find(|e| e.field == field.name)
                    .map(|e| e.message.clone());
                field
            })
            .collect()
    }

    /// JSON the form template expects: the layout sections, each holding its
    /// merged field views. Every field renders exactly once - fields not
    /// claimed by a declared section are appended in a trailing untitled
    /// section.
    fn form_data(
        &self,
        title: String,
        action: String,
        fields: Vec<FieldView>,
        errors: &[FieldError],
    ) -> serde_json::Value {
        let mut claimed = std::collections::HashSet::new();
        let mut sections = Vec::new();
        for meta in self.resource.form_sections() {
            let section_fields: Vec<FieldView> = meta
                .field_names
                .iter()
                .filter_map(|name| fields.iter().find(|field| &field.name == name))
                .cloned()
                .collect();
            if section_fields.is_empty() {
                continue;
            }
            claimed.extend(section_fields.iter().map(|field| field.name.clone()));
            sections.push(serde_json::json!({
                "title": meta.title,
                "description": meta.description,
                "fields": section_fields,
            }));
        }
        let unclaimed: Vec<FieldView> = fields
            .iter()
            .filter(|field| !claimed.contains(&field.name))
            .cloned()
            .collect();
        if !unclaimed.is_empty() {
            sections.push(serde_json::json!({
                "title": null,
                "description": null,
                "fields": unclaimed,
            }));
        }

        serde_json::json!({
            "title": title,
            "action": action,
            "cancel_url": self.base_url(),
            "errors": errors,
            "sections": sections,
            "multipart": self
                .resource
                .form_fields()
                .iter()
                .any(|field| field.kind == FieldKind::File),
            "uploads_base": format!("{}/uploads", self.base_url()),
        })
    }
}

/// Rows of a repeater field for re-rendering: submitted pairs keep their
/// keys and submission order; stored JSON pre-fills use `stored-{index}`
/// keys. Per-cell errors come from `{field}[{key}][{subfield}]` entries.
fn repeater_rows_view(
    field: &FieldView,
    values: &FormValues,
    errors: &[FieldError],
) -> Vec<RepeaterRowView> {
    let prefix = format!("{}[", field.name);
    let mut rows: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for (name, value) in &values.ordered {
        let Some(rest) = name.strip_prefix(&prefix) else {
            continue;
        };
        let Some((key, subfield)) = rest.split_once("][") else {
            continue;
        };
        let Some(subfield) = subfield.strip_suffix(']') else {
            continue;
        };
        match rows.iter_mut().find(|(existing, _)| existing == key) {
            Some((_, pairs)) => pairs.push((subfield.to_string(), value.clone())),
            None => rows.push((key.to_string(), vec![(subfield.to_string(), value.clone())])),
        }
    }
    if rows.is_empty() {
        if let Some(text) = values.single.get(&field.name) {
            if let Ok(serde_json::Value::Array(items)) = serde_json::from_str(text) {
                rows = items
                    .iter()
                    .enumerate()
                    .map(|(index, item)| {
                        let pairs = item
                            .as_object()
                            .map(|object| {
                                object
                                    .iter()
                                    .map(|(key, value)| {
                                        (
                                            key.clone(),
                                            match value {
                                                serde_json::Value::String(text) => text.clone(),
                                                other => other.to_string(),
                                            },
                                        )
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        (format!("stored-{index}"), pairs)
                    })
                    .collect();
            }
        }
    }

    rows.into_iter()
        .map(|(key, pairs)| RepeaterRowView {
            cells: field
                .subfields
                .iter()
                .map(|subfield| {
                    let value = pairs
                        .iter()
                        .rev()
                        .find(|(name, _)| name == &subfield.name)
                        .map(|(_, value)| value.clone())
                        .unwrap_or_default();
                    let error = errors
                        .iter()
                        .find(|error| {
                            error.field == format!("{}[{}][{}]", field.name, key, subfield.name)
                        })
                        .map(|error| error.message.clone());
                    RepeaterCellView {
                        name: subfield.name.clone(),
                        label: subfield.label.clone(),
                        kind: subfield.kind,
                        required: subfield.required,
                        options: subfield.options.clone(),
                        checked: matches!(value.as_str(), "1" | "true" | "on"),
                        input_id: format!("f-{}-{}-{}", field.name, key, subfield.name),
                        value,
                        error,
                    }
                })
                .collect(),
            key,
        })
        .collect()
}

/// Storage namespace of one resource's uploads (also the URL prefix the
/// download route serves).
fn uploads_prefix(panel_path: &str, resource_slug: &str) -> String {
    format!(
        "admin-uploads/{}/{resource_slug}",
        panel_path.trim_matches('/')
    )
}

/// Validate and store the submitted file parts, then turn each stored file
/// into the field's value pair.
///
/// All files are validated first (signature, declared allowlist, size) and
/// only stored when every one of them is valid, so a rejected submission
/// leaves no files behind. A `{name}__clear` checkbox clears the column
/// (empty value pair) and any plain text submitted under a file field's
/// name is discarded - only verified uploads can set it.
async fn store_uploads(
    ctx: &AppContext,
    fields: &[FieldView],
    prefix: &str,
    input: &mut FormInput,
) -> Vec<FieldError> {
    let mut errors = Vec::new();
    let mut pending: Vec<(String, String, Bytes)> = Vec::new();

    for field in fields.iter().filter(|field| field.kind == FieldKind::File) {
        let name = field.name.clone();
        let clear_key = format!("{name}__clear");
        let clear = input.get(&clear_key).is_some();
        input.remove(&name);
        input.remove(&clear_key);

        let files: Vec<&UploadedFile> = input
            .files()
            .iter()
            .filter(|file| file.field == name)
            .collect();
        if files.len() > 1 {
            errors.push(FieldError {
                field: name,
                message: "only one file per field is supported".to_string(),
            });
            continue;
        }
        match files.first() {
            Some(file) => match UploadType::detect(&file.bytes) {
                None => errors.push(FieldError {
                    field: name,
                    message: "unsupported file type".to_string(),
                }),
                Some(kind) if !field.accept.iter().any(|mime| mime == kind.mime()) => {
                    errors.push(FieldError {
                        field: name,
                        message: format!(
                            "unsupported file type (accepted: {})",
                            field.accept.join(", ")
                        ),
                    });
                }
                Some(_) if file.bytes.len() as u64 > field.max_size => {
                    let limit = if field.max_size >= 1024 * 1024 {
                        format!("{} MiB", field.max_size / 1024 / 1024)
                    } else {
                        format!("{} KiB", (field.max_size / 1024).max(1))
                    };
                    errors.push(FieldError {
                        field: name,
                        message: format!("file exceeds the {limit} limit"),
                    });
                }
                Some(kind) => {
                    pending.push((
                        name,
                        format!("{}.{}", Uuid::new_v4(), kind.extension()),
                        file.bytes.clone(),
                    ));
                }
            },
            None => {
                if clear {
                    // Present but empty: clears the column (see apply).
                    input.push(name, "");
                }
            }
        }
    }

    if !errors.is_empty() {
        return errors;
    }

    for (field, stored, bytes) in pending {
        let key = format!("{prefix}/{stored}");
        match ctx.storage.upload(std::path::Path::new(&key), &bytes).await {
            Ok(()) => input.push(field, stored),
            Err(err) => {
                tracing::error!(error = %err, "failed to store an uploaded file");
                errors.push(FieldError {
                    field,
                    message: "could not store the file".to_string(),
                });
            }
        }
    }
    errors
}

/// Query parameters of list pages.
#[derive(Debug, Deserialize)]
pub struct ListParams {
    /// 1-based page number.
    pub page: Option<u64>,
    /// Flash code shown after a redirect (e.g. `created`).
    pub flash: Option<String>,
    /// Free-text search (declared search columns only).
    pub q: Option<String>,
    /// Column key to sort by (allowlisted per resource).
    pub sort: Option<String>,
    /// Sort direction: `desc` for descending, anything else ascending.
    pub dir: Option<String>,
}

/// Maximum records removable in one bulk action.
pub const MAX_BULK_DELETE: usize = 50;
/// Maximum rows a CSV export returns.
pub const MAX_EXPORT_ROWS: u64 = 10_000;

/// Map a flash code from the URL to a message.
fn flash_message(code: &str) -> Option<&'static str> {
    match code {
        "created" => Some("Record created."),
        "updated" => Some("Record updated."),
        "deleted" => Some("Record deleted."),
        "bulk_deleted" => Some("Selected records deleted."),
        _ => None,
    }
}

/// Register all routes of one resource under `{panel.path}/{resource.slug}`.
///
/// When the panel has a login page (`login_enabled`), every route is guarded:
/// anonymous browser requests redirect to the login page, HTMX requests get
/// 401.
pub fn resource_routes(
    panel: Arc<PanelConfig>,
    resource: Arc<dyn ResourceOps>,
    audit: Arc<dyn Audit>,
    login_enabled: bool,
) -> Routes {
    let timeout = panel.request_timeout;
    let login_path = format!("{}/login", panel.path);
    let state = ResourceState {
        panel,
        resource,
        audit,
        login_enabled,
    };
    let prefix = state.base_url();
    let has_file_fields = state
        .resource
        .form_fields()
        .iter()
        .any(|field| field.kind == FieldKind::File);

    let routes = Routes::new()
        .prefix(&prefix)
        .add("", get(list).post(create))
        .add("/uploads/{file}", get(upload_download))
        .add("/new", get(new_form))
        .add("/export", get(export))
        .add("/bulk-delete", post(bulk_delete))
        .add("/relation/{name}/search", get(relation_search))
        .add("/relation/{name}/select/{id}", get(relation_select))
        .add("/relation/{name}/clear", get(relation_clear))
        .add("/{id}/relation/{name}/list", get(related_list))
        .add(
            "/{id}/relation/{name}/attach-search",
            get(related_attach_search),
        )
        .add(
            "/{id}/relation/{name}/attach/{related_id}",
            post(related_attach),
        )
        .add(
            "/{id}/relation/{name}/detach/{related_id}",
            post(related_detach),
        )
        .add("/{id}/relation/{name}/card", get(related_one_card))
        .add("/{id}/relation/{name}/form", get(related_one_form))
        .add("/{id}/relation/{name}/save", post(related_one_save))
        .add("/{id}/edit", get(edit_form))
        .add("/{id}", get(detail).post(update))
        .add("/{id}/delete", post(delete))
        .layer(Extension(state.clone()))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            timeout,
        ));

    // Per-principal rate limiting (the LoginPath extension stays outermost
    // so the limiter's authentication can redirect anonymous requests).
    let routes = if state.panel.rate_limit.is_some() {
        routes.layer(axum::middleware::from_fn_with_state(
            state.panel.rate_limiter.clone(),
            crate::rate_limit::rate_limit,
        ))
    } else {
        routes
    };

    // Multipart bodies exceed axum's 2 MiB default; the explicit cap keeps
    // the extractor's own limits authoritative.
    let routes = if has_file_fields {
        routes.layer(DefaultBodyLimit::max(
            crate::upload::MAX_TOTAL_UPLOAD_BYTES + 1024 * 1024,
        ))
    } else {
        routes
    };

    let routes = routes.layer(axum::middleware::from_fn_with_state(
        crate::error::ErrorPageContext::from_config(&state.panel),
        crate::error::html_error_pages,
    ));

    if login_enabled {
        routes.layer(Extension(crate::auth::LoginPath(login_path)))
    } else {
        routes
    }
}

/// Record a successful mutation through the panel's audit hook.
async fn record_audit(
    db: &DatabaseConnection,
    state: &ResourceState,
    claims: &loco_rs::auth::jwt::UserClaims,
    action: AuditAction,
    record_id: Option<String>,
) {
    state
        .audit
        .record(
            db,
            &AuditEvent {
                actor_pid: claims.pid.clone(),
                action,
                resource: state.resource.slug().to_string(),
                record_id,
                outcome: AuditOutcome::Success,
            },
        )
        .await;
}

fn redirect(location: &str) -> Response {
    let mut response = StatusCode::SEE_OTHER.into_response();
    if let Ok(value) = header::HeaderValue::from_str(location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
}

/// GET one stored upload, authorized by the resource's View policy.
///
/// Files are never served statically: the generated name is validated
/// strictly (no separators, known extension), the storage key is rebuilt
/// server-side, and non-image types always download as attachments.
async fn upload_download(
    State(ctx): State<AppContext>,
    jwt: PanelAuth,
    Extension(state): Extension<ResourceState>,
    Path(file): Path<String>,
) -> AdminResult<Response> {
    if !state.resource.can(&jwt.claims, Action::View) {
        return Err(AdminError::Forbidden);
    }
    let Some((stem, extension)) = file.rsplit_once('.') else {
        return Err(AdminError::NotFound);
    };
    if stem.is_empty()
        || !stem.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        || extension.is_empty()
        || !extension.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return Err(AdminError::NotFound);
    }
    let Some(kind) = UploadType::from_extension(&extension.to_ascii_lowercase()) else {
        return Err(AdminError::NotFound);
    };

    let key = format!(
        "{}/{file}",
        uploads_prefix(&state.panel.path, state.resource.slug())
    );
    let bytes: Vec<u8> = ctx
        .storage
        .download(std::path::Path::new(&key))
        .await
        .map_err(|err| {
            tracing::debug!(error = %err, "upload not found in storage");
            AdminError::NotFound
        })?;

    let mut response = bytes.into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind.mime()));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=3600"),
    );
    let disposition = if kind.is_inline_safe() {
        "inline"
    } else {
        "attachment"
    };
    if let Ok(value) = HeaderValue::from_str(&format!("{disposition}; filename=\"{file}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(response)
}

/// GET list page, or the bare table fragment for HTMX requests.
async fn list(
    State(ctx): State<AppContext>,
    ViewEngine(v): ViewEngine<TeraView>,
    jwt: PanelAuth,
    Extension(state): Extension<ResourceState>,
    Query(params): Query<ListParams>,
    headers: HeaderMap,
    uri: Uri,
) -> AdminResult<Response> {
    if !state.resource.can(&jwt.claims, Action::List) {
        return Err(AdminError::Forbidden);
    }

    let descending = params.dir.as_deref() == Some("desc");
    let query = crate::resource::ListQuery {
        page: params.page.unwrap_or(1).max(1),
        per_page: state.resource.per_page(),
        search: params.q.clone().unwrap_or_default(),
        sort: params.sort.clone(),
        descending,
    };
    let page_data = state.resource.list(&ctx.db, &query).await?;

    let panel_ctx = PanelContext::new(state.panel.clone(), jwt.claims)
        .with_current_path(uri.path())
        .with_logout_url(state.logout_url());
    let mut data = panel_ctx.view_data();
    data["resource"] = serde_json::json!({
        "label": state.resource.label(),
        "slug": state.resource.slug(),
        "columns": state.resource.table_columns(),
        "page": page_data,
    });
    data["list"] = serde_json::json!({
        "search_enabled": state.resource.searchable(),
        "query": query.search,
        "sort": query.sort.unwrap_or_default(),
        "dir": if descending { "desc" } else { "asc" },
    });
    data["flash"] = serde_json::json!(params.flash.as_deref().and_then(flash_message));
    // Full pages show the flash as a global toast (layout); swapped
    // fragments keep it inline and the client promotes it once.
    let is_htmx = headers.contains_key("hx-request");
    data["inline_flash"] = serde_json::json!(is_htmx);

    // HX-Request is a rendering hint only - never an authorization input.
    let template = if is_htmx {
        views::RESOURCE_TABLE_FRAGMENT
    } else {
        views::RESOURCE_LIST_TEMPLATE
    };
    views::render_template(&v, template, data)
}

/// GET the read-only record detail page.
async fn detail(
    State(ctx): State<AppContext>,
    ViewEngine(v): ViewEngine<TeraView>,
    jwt: PanelAuth,
    Extension(state): Extension<ResourceState>,
    Path(id): Path<String>,
    uri: Uri,
) -> AdminResult<Response> {
    if !state.resource.can(&jwt.claims, Action::View) {
        return Err(AdminError::Forbidden);
    }
    let record = state
        .resource
        .find(&ctx.db, &id)
        .await?
        .ok_or(AdminError::NotFound)?;

    let rows: Vec<serde_json::Value> = record
        .cells
        .iter()
        .zip(state.resource.table_columns())
        .map(|(cell, column)| {
            // Stored HTML may predate the current sanitizer policy: the
            // detail page re-sanitizes before rendering it raw (docs/16 §9).
            let value = if cell.kind == crate::resource::CellKind::RichText {
                crate::rich_text::sanitize(&cell.value, crate::rich_text::RichTextPreset::Default)
                    .map(crate::rich_text::SanitizedHtml::into_inner)
                    .unwrap_or_default()
            } else {
                cell.value.clone()
            };
            serde_json::json!({
                "label": column.label,
                "value": value,
                "kind": cell.kind,
            })
        })
        .collect();

    let can_edit = state.resource.can(&jwt.claims, Action::Update);
    let can_delete = state.resource.can(&jwt.claims, Action::Delete);
    let panel_ctx = PanelContext::new(state.panel.clone(), jwt.claims)
        .with_current_path(uri.path())
        .with_logout_url(state.logout_url());
    let mut data = panel_ctx.view_data();
    data["resource"] = serde_json::json!({
        "label": state.resource.label(),
        "slug": state.resource.slug(),
    });
    data["record"] = serde_json::json!({
        "id": record.id,
        "rows": rows,
    });
    data["can_edit"] = serde_json::json!(can_edit);
    data["can_delete"] = serde_json::json!(can_delete);
    views::render_template(&v, views::RESOURCE_DETAIL_TEMPLATE, data)
}

/// GET the create form.
async fn new_form(
    State(ctx): State<AppContext>,
    ViewEngine(v): ViewEngine<TeraView>,
    jwt: PanelAuth,
    Extension(state): Extension<ResourceState>,
    uri: Uri,
) -> AdminResult<Response> {
    if !state.resource.can(&jwt.claims, Action::Create) {
        return Err(AdminError::Forbidden);
    }
    let values = FormValues::default();
    let fields = ResourceState::merge_fields(state.resource.form_fields(), &values, &[]);
    let form = state.form_data(
        format!("New {}", state.resource.label()),
        state.base_url(),
        fields,
        &[],
    );
    let data = form_data_ctx(&v, &state, &ctx.db, jwt.claims, &values, form, uri.path()).await?;
    views::render_template(&v, views::RESOURCE_FORM_TEMPLATE, data)
}

/// GET the edit form for one record.
async fn edit_form(
    State(ctx): State<AppContext>,
    ViewEngine(v): ViewEngine<TeraView>,
    jwt: PanelAuth,
    Extension(state): Extension<ResourceState>,
    Path(id): Path<String>,
    uri: Uri,
) -> AdminResult<Response> {
    if !state.resource.can(&jwt.claims, Action::View) {
        return Err(AdminError::Forbidden);
    }
    let record = state
        .resource
        .find(&ctx.db, &id)
        .await?
        .ok_or(AdminError::NotFound)?;
    let values = record.to_form_values();
    let fields = ResourceState::merge_fields(state.resource.form_fields(), &values, &[]);
    let form = state.form_data(
        format!("Edit {}", state.resource.label()),
        format!("{}/{}", state.base_url(), record.id),
        fields,
        &[],
    );
    let data = form_data_ctx(&v, &state, &ctx.db, jwt.claims, &values, form, uri.path()).await?;
    let mut data = data;
    data["related"] = related_sections(&v, &state, &ctx.db, &record.id).await?;
    views::render_template(&v, views::RESOURCE_FORM_TEMPLATE, data)
}

/// POST create.
async fn create(
    State(ctx): State<AppContext>,
    ViewEngine(v): ViewEngine<TeraView>,
    jwt: PanelAuth,
    Extension(state): Extension<ResourceState>,
    uri: Uri,
    AdminForm { mut input }: AdminForm,
) -> AdminResult<Response> {
    if !state.resource.can(&jwt.claims, Action::Create) {
        return Err(AdminError::Forbidden);
    }
    let upload_errors = store_uploads(
        &ctx,
        &state.resource.form_fields(),
        &uploads_prefix(&state.panel.path, state.resource.slug()),
        &mut input,
    )
    .await;
    let outcome = if upload_errors.is_empty() {
        state.resource.create(&ctx.db, &input).await?
    } else {
        FormOutcome::Invalid(upload_errors)
    };
    match outcome {
        FormOutcome::Created(id) => {
            record_audit(&ctx.db, &state, &jwt.claims, AuditAction::Create, Some(id)).await;
            Ok(redirect(&format!("{}?flash=created", state.base_url())))
        }
        FormOutcome::Updated => Ok(redirect(&format!("{}?flash=updated", state.base_url()))),
        FormOutcome::Invalid(errors) => {
            let values = input.to_form_values();
            let fields =
                ResourceState::merge_fields(state.resource.form_fields(), &values, &errors);
            let form = state.form_data(
                format!("New {}", state.resource.label()),
                state.base_url(),
                fields,
                &errors,
            );
            let data =
                form_data_ctx(&v, &state, &ctx.db, jwt.claims, &values, form, uri.path()).await?;
            with_status(
                views::render_template(&v, views::RESOURCE_FORM_TEMPLATE, data)?,
                StatusCode::UNPROCESSABLE_ENTITY,
            )
        }
    }
}

/// POST update.
async fn update(
    State(ctx): State<AppContext>,
    ViewEngine(v): ViewEngine<TeraView>,
    jwt: PanelAuth,
    Extension(state): Extension<ResourceState>,
    Path(id): Path<String>,
    uri: Uri,
    AdminForm { mut input }: AdminForm,
) -> AdminResult<Response> {
    if !state.resource.can(&jwt.claims, Action::Update) {
        return Err(AdminError::Forbidden);
    }
    let upload_errors = store_uploads(
        &ctx,
        &state.resource.form_fields(),
        &uploads_prefix(&state.panel.path, state.resource.slug()),
        &mut input,
    )
    .await;
    let outcome = if upload_errors.is_empty() {
        state.resource.update(&ctx.db, &id, &input).await?
    } else {
        FormOutcome::Invalid(upload_errors)
    };
    match outcome {
        FormOutcome::Updated => {
            record_audit(
                &ctx.db,
                &state,
                &jwt.claims,
                AuditAction::Update,
                Some(id.clone()),
            )
            .await;
            Ok(redirect(&format!("{}?flash=updated", state.base_url())))
        }
        FormOutcome::Created(id) => {
            record_audit(&ctx.db, &state, &jwt.claims, AuditAction::Create, Some(id)).await;
            Ok(redirect(&format!("{}?flash=created", state.base_url())))
        }
        FormOutcome::Invalid(errors) => {
            let values = input.to_form_values();
            let fields =
                ResourceState::merge_fields(state.resource.form_fields(), &values, &errors);
            let form = state.form_data(
                format!("Edit {}", state.resource.label()),
                format!("{}/{}", state.base_url(), id),
                fields,
                &errors,
            );
            let data =
                form_data_ctx(&v, &state, &ctx.db, jwt.claims, &values, form, uri.path()).await?;
            with_status(
                views::render_template(&v, views::RESOURCE_FORM_TEMPLATE, data)?,
                StatusCode::UNPROCESSABLE_ENTITY,
            )
        }
    }
}

/// POST delete.
async fn delete(
    State(ctx): State<AppContext>,
    jwt: PanelAuth,
    Extension(state): Extension<ResourceState>,
    Path(id): Path<String>,
) -> AdminResult<Response> {
    if !state.resource.can(&jwt.claims, Action::Delete) {
        return Err(AdminError::Forbidden);
    }
    state.resource.delete(&ctx.db, &id).await?;
    record_audit(&ctx.db, &state, &jwt.claims, AuditAction::Delete, Some(id)).await;
    Ok(redirect(&format!("{}?flash=deleted", state.base_url())))
}

/// POST bulk delete: removes the selected records (bounded, authorized,
/// audited per record).
async fn bulk_delete(
    State(ctx): State<AppContext>,
    jwt: PanelAuth,
    Extension(state): Extension<ResourceState>,
    Form(pairs): Form<Vec<(String, String)>>,
) -> AdminResult<Response> {
    if !state.resource.can(&jwt.claims, Action::Delete) {
        return Err(AdminError::Forbidden);
    }

    let ids: Vec<String> = pairs
        .into_iter()
        .filter(|(key, _)| key == "ids")
        .map(|(_, value)| value)
        .collect();

    if ids.is_empty() {
        return Err(AdminError::Validation("no records selected".to_string()));
    }
    if ids.len() > MAX_BULK_DELETE {
        return Err(AdminError::Validation(format!(
            "at most {MAX_BULK_DELETE} records can be deleted at once"
        )));
    }

    for id in &ids {
        state.resource.delete(&ctx.db, id).await?;
        record_audit(
            &ctx.db,
            &state,
            &jwt.claims,
            AuditAction::Delete,
            Some(id.clone()),
        )
        .await;
    }

    Ok(redirect(&format!(
        "{}?flash=bulk_deleted",
        state.base_url()
    )))
}

/// GET CSV export of the resource table columns (bounded by
/// [`MAX_EXPORT_ROWS`]).
async fn export(
    State(ctx): State<AppContext>,
    jwt: PanelAuth,
    Extension(state): Extension<ResourceState>,
) -> AdminResult<Response> {
    if !state.resource.can(&jwt.claims, Action::List) {
        return Err(AdminError::Forbidden);
    }

    let columns = state.resource.table_columns();
    let per_page = crate::resource::MAX_PER_PAGE;
    let mut rows = Vec::new();
    let mut page = 1;
    loop {
        let query = crate::resource::ListQuery {
            page,
            per_page,
            ..Default::default()
        };
        let data = state.resource.list(&ctx.db, &query).await?;
        rows.extend(data.records);
        if page >= data.total_pages || rows.len() as u64 >= MAX_EXPORT_ROWS {
            break;
        }
        page += 1;
    }
    rows.truncate(MAX_EXPORT_ROWS as usize);

    let mut csv = String::new();
    csv.push_str(
        &columns
            .iter()
            .map(|column| csv_escape(&column.label))
            .collect::<Vec<_>>()
            .join(","),
    );
    csv.push('\n');
    for row in &rows {
        csv.push_str(
            &row.cells
                .iter()
                .map(|cell| csv_escape(&cell.value))
                .collect::<Vec<_>>()
                .join(","),
        );
        csv.push('\n');
    }

    let mut response = csv.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    if let Ok(value) = header::HeaderValue::from_str(&format!(
        "attachment; filename=\"{}.csv\"",
        state.resource.slug()
    )) {
        response
            .headers_mut()
            .insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(response)
}

/// Neutralize spreadsheet formulas and quote a CSV field when needed.
fn csv_escape(value: &str) -> String {
    let needs_neutralization = value.starts_with(['=', '+', '-', '@', '\t', '\r'])
        && !value.parse::<f64>().is_ok_and(f64::is_finite);
    let sanitized = if needs_neutralization {
        format!("'{value}")
    } else {
        value.to_string()
    };
    if sanitized.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", sanitized.replace('"', "\"\""))
    } else {
        sanitized
    }
}

fn form_data_with_panel(
    state: &ResourceState,
    claims: loco_rs::auth::jwt::UserClaims,
    form: serde_json::Value,
    current_path: &str,
) -> serde_json::Value {
    let panel_ctx = PanelContext::new(state.panel.clone(), claims)
        .with_current_path(current_path)
        .with_logout_url(state.logout_url());
    let mut data = panel_ctx.view_data();
    data["form"] = form;
    data
}

fn with_status(mut response: Response, status: StatusCode) -> AdminResult<Response> {
    *response.status_mut() = status;
    Ok(response)
}

/// State shared by every route of one mounted custom page.
#[derive(Clone)]
pub struct PageState {
    /// Panel the page belongs to.
    pub panel: Arc<PanelConfig>,
    /// The page itself.
    pub page: Arc<dyn PageOps>,
    /// Whether the panel login page (and its logout route) is enabled.
    pub login_enabled: bool,
}

/// Register the route of one custom page under `{panel.path}/{page.slug}`.
pub fn page_routes(panel: Arc<PanelConfig>, page: Arc<dyn PageOps>, login_enabled: bool) -> Routes {
    let timeout = panel.request_timeout;
    let login_path = format!("{}/login", panel.path);
    let state = PageState {
        panel,
        page,
        login_enabled,
    };
    let prefix = format!("{}/{}", state.panel.path, state.page.slug());

    let routes = Routes::new()
        .prefix(&prefix)
        .add("", get(page_handler))
        .layer(Extension(state.clone()))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            timeout,
        ));

    let routes = if state.panel.rate_limit.is_some() {
        routes.layer(axum::middleware::from_fn_with_state(
            state.panel.rate_limiter.clone(),
            crate::rate_limit::rate_limit,
        ))
    } else {
        routes
    };

    let routes = routes.layer(axum::middleware::from_fn_with_state(
        crate::error::ErrorPageContext::from_config(&state.panel),
        crate::error::html_error_pages,
    ));

    if login_enabled {
        routes.layer(Extension(crate::auth::LoginPath(login_path)))
    } else {
        routes
    }
}

/// GET a custom page.
async fn page_handler(
    State(app): State<AppContext>,
    ViewEngine(v): ViewEngine<TeraView>,
    jwt: PanelAuth,
    Extension(state): Extension<PageState>,
    uri: Uri,
) -> AdminResult<Response> {
    if !state.page.can(&jwt.claims) {
        return Err(AdminError::Forbidden);
    }
    let logout_url = state
        .login_enabled
        .then(|| format!("{}/logout", state.panel.path));
    let panel_ctx = PanelContext::new(state.panel.clone(), jwt.claims)
        .with_current_path(uri.path())
        .with_logout_url(logout_url);
    state.page.render(&app, &v, &panel_ctx).await
}

/// Query parameters of relation search.
#[derive(Debug, Deserialize)]
pub struct RelationSearchParams {
    /// Search text.
    pub q: Option<String>,
}

/// Build the relation-widget JSON consumed by the form template.
fn relation_views(
    v: &TeraView,
    state: &ResourceState,
    selected: &std::collections::HashMap<String, OptionView>,
) -> AdminResult<serde_json::Value> {
    let base = state.base_url();
    let items = state
        .resource
        .relations()
        .into_iter()
        .map(|relation| {
            let clear_url = format!("{base}/relation/{}/clear", relation.name);
            let selected_html = v
                .render(
                    views::RELATION_SELECTED_FRAGMENT,
                    serde_json::json!({
                        "fk": relation.fk,
                        "name": relation.name,
                        "nullable": relation.nullable,
                        "clear_url": clear_url,
                        "selected": selected.get(&relation.name),
                    }),
                )
                .map_err(|err| AdminError::internal(err.to_string()))?;
            Ok(serde_json::json!({
                "name": relation.name,
                "label": relation.label,
                "search_url": format!("{base}/relation/{}/search", relation.name),
                "selected_html": selected_html,
            }))
        })
        .collect::<AdminResult<Vec<_>>>()?;
    Ok(serde_json::json!(items))
}

/// Panel + relation data shared by every form render.
async fn form_data_ctx(
    v: &TeraView,
    state: &ResourceState,
    db: &DatabaseConnection,
    claims: loco_rs::auth::jwt::UserClaims,
    values: &FormValues,
    form: serde_json::Value,
    current_path: &str,
) -> AdminResult<serde_json::Value> {
    let mut selected = std::collections::HashMap::new();
    for relation in state.resource.relations() {
        if let Some(id) = values.single.get(&relation.fk) {
            if !id.is_empty() {
                if let Ok(Some(option)) = state
                    .resource
                    .relation_preview(db, &relation.name, id)
                    .await
                {
                    selected.insert(relation.name, option);
                }
            }
        }
    }
    // The editor bundle loads only on pages that can render one (the main
    // form or any has-one form of this resource).
    let rich_text = state
        .resource
        .form_fields()
        .iter()
        .any(|field| field.kind == FieldKind::RichText)
        || state.resource.has_one_relations().iter().any(|relation| {
            state
                .resource
                .related_one_fields(&relation.name)
                .map(|fields| fields.iter().any(|field| field.kind == FieldKind::RichText))
                .unwrap_or(false)
        });

    let mut data = form_data_with_panel(state, claims, form, current_path);
    data["relations"] = relation_views(v, state, &selected)?;
    data["related"] = serde_json::json!([]);
    data["rich_text"] = serde_json::json!(rich_text);
    Ok(data)
}

/// GET async search results for a relation widget.
async fn relation_search(
    State(ctx): State<AppContext>,
    ViewEngine(v): ViewEngine<TeraView>,
    jwt: PanelAuth,
    Extension(state): Extension<ResourceState>,
    Path(name): Path<String>,
    Query(params): Query<RelationSearchParams>,
) -> AdminResult<Response> {
    if !state.resource.can_select_relation(&jwt.claims, &name) {
        return Err(AdminError::Forbidden);
    }
    let options = state
        .resource
        .relation_options(&ctx.db, &name, params.q.as_deref().unwrap_or_default())
        .await?;
    let data = serde_json::json!({
        "name": name,
        "select_base": format!("{}/relation/{}/select", state.base_url(), name),
        "options": options,
    });
    views::render_template(&v, views::RELATION_SEARCH_FRAGMENT, data)
}

/// GET selected-record preview fragment (sets the hidden foreign-key input).
async fn relation_select(
    State(ctx): State<AppContext>,
    ViewEngine(v): ViewEngine<TeraView>,
    jwt: PanelAuth,
    Extension(state): Extension<ResourceState>,
    Path((name, id)): Path<(String, String)>,
) -> AdminResult<Response> {
    if !state.resource.can_select_relation(&jwt.claims, &name) {
        return Err(AdminError::Forbidden);
    }
    let selected = state
        .resource
        .relation_preview(&ctx.db, &name, &id)
        .await?
        .ok_or(AdminError::NotFound)?;
    let relation = state
        .resource
        .relations()
        .into_iter()
        .find(|relation| relation.name == name)
        .ok_or(AdminError::NotFound)?;
    let data = serde_json::json!({
        "fk": relation.fk,
        "name": relation.name,
        "nullable": relation.nullable,
        "clear_url": format!("{}/relation/{}/clear", state.base_url(), relation.name),
        "selected": selected,
    });
    views::render_template(&v, views::RELATION_SELECTED_FRAGMENT, data)
}

/// GET cleared-selection fragment (nullable relations only).
async fn relation_clear(
    ViewEngine(v): ViewEngine<TeraView>,
    jwt: PanelAuth,
    Extension(state): Extension<ResourceState>,
    Path(name): Path<String>,
) -> AdminResult<Response> {
    if !state.resource.can_select_relation(&jwt.claims, &name) {
        return Err(AdminError::Forbidden);
    }
    let relation = state
        .resource
        .relations()
        .into_iter()
        .find(|relation| relation.name == name)
        .ok_or(AdminError::NotFound)?;
    if !relation.nullable {
        return Err(AdminError::Validation(
            "cannot clear a required relation".to_string(),
        ));
    }
    let data = serde_json::json!({
        "fk": relation.fk,
        "name": relation.name,
        "nullable": true,
        "clear_url": format!("{}/relation/{}/clear", state.base_url(), relation.name),
        "selected": null,
    });
    views::render_template(&v, views::RELATION_SELECTED_FRAGMENT, data)
}

/// Query parameters of related-record lists.
#[derive(Debug, Deserialize)]
pub struct RelatedListParams {
    /// 1-based page number.
    pub page: Option<u64>,
    /// Search text.
    pub q: Option<String>,
}

/// Template data for the related-records list fragment.
#[allow(clippy::too_many_arguments)]
fn related_list_data(
    state: &ResourceState,
    parent_id: &str,
    name: &str,
    label: &str,
    columns: Vec<crate::resource::ColumnView>,
    record_path: Option<String>,
    can_detach: bool,
    page: crate::resource::RecordPage,
    query: &str,
) -> serde_json::Value {
    let relation_base = format!("{}/{}/relation/{}", state.base_url(), parent_id, name);
    serde_json::json!({
        "name": name,
        "label": label,
        "columns": columns,
        "record_path": record_path,
        "detach": can_detach,
        "relation_base": relation_base,
        "page": page,
        "query": query,
        "list_url": format!("{relation_base}/list"),
    })
}

/// Render the related-records list fragment for `parent_id`.
async fn render_related_list(
    v: &TeraView,
    state: &ResourceState,
    db: &DatabaseConnection,
    parent_id: &str,
    name: &str,
    page: u64,
    query: &str,
) -> AdminResult<Response> {
    let has_many = state
        .resource
        .has_many_relations()
        .into_iter()
        .find(|relation| relation.name == name);
    let many_to_many = state
        .resource
        .belongs_to_many_relations()
        .into_iter()
        .find(|relation| relation.name == name);
    let (label, columns, record_path, can_detach) = if let Some(relation) = has_many {
        (
            relation.label,
            relation.columns,
            relation.record_path,
            false,
        )
    } else if let Some(relation) = many_to_many {
        (relation.label, relation.columns, relation.record_path, true)
    } else {
        return Err(AdminError::NotFound);
    };

    let page_data = state
        .resource
        .related_page(
            db,
            parent_id,
            name,
            page,
            crate::resource::DEFAULT_PER_PAGE,
            query,
        )
        .await?;
    let data = related_list_data(
        state,
        parent_id,
        name,
        &label,
        columns,
        record_path,
        can_detach,
        page_data,
        query,
    );
    views::render_template(v, views::RELATED_LIST_FRAGMENT, data)
}

/// GET one page of related records (fragment).
async fn related_list(
    State(ctx): State<AppContext>,
    ViewEngine(v): ViewEngine<TeraView>,
    jwt: PanelAuth,
    Extension(state): Extension<ResourceState>,
    Path((id, name)): Path<(String, String)>,
    Query(params): Query<RelatedListParams>,
) -> AdminResult<Response> {
    if !state.resource.can_select_relation(&jwt.claims, &name) {
        return Err(AdminError::Forbidden);
    }
    render_related_list(
        &v,
        &state,
        &ctx.db,
        &id,
        &name,
        params.page.unwrap_or(1),
        params.q.as_deref().unwrap_or_default(),
    )
    .await
}

/// GET search results for attaching an existing record (fragment).
async fn related_attach_search(
    State(ctx): State<AppContext>,
    ViewEngine(v): ViewEngine<TeraView>,
    jwt: PanelAuth,
    Extension(state): Extension<ResourceState>,
    Path((id, name)): Path<(String, String)>,
    Query(params): Query<RelationSearchParams>,
) -> AdminResult<Response> {
    if !state.resource.can_select_relation(&jwt.claims, &name) {
        return Err(AdminError::Forbidden);
    }
    let options = state
        .resource
        .attach_options(&ctx.db, &id, &name, params.q.as_deref().unwrap_or_default())
        .await?;
    let data = serde_json::json!({
        "name": name,
        "attach_base": format!("{}/{}/relation/{}/attach", state.base_url(), id, name),
        "options": options,
    });
    views::render_template(&v, views::RELATED_ATTACH_SEARCH_FRAGMENT, data)
}

/// POST attach an existing record; answers the refreshed list fragment.
async fn related_attach(
    State(ctx): State<AppContext>,
    ViewEngine(v): ViewEngine<TeraView>,
    jwt: PanelAuth,
    Extension(state): Extension<ResourceState>,
    Path((id, name, related_id)): Path<(String, String, String)>,
) -> AdminResult<Response> {
    if !state.resource.can(&jwt.claims, Action::Update) {
        return Err(AdminError::Forbidden);
    }
    state
        .resource
        .attach_related(&ctx.db, &id, &name, &related_id)
        .await?;
    render_related_list(&v, &state, &ctx.db, &id, &name, 1, "").await
}

/// POST detach a linked record; answers the refreshed list fragment.
async fn related_detach(
    State(ctx): State<AppContext>,
    ViewEngine(v): ViewEngine<TeraView>,
    jwt: PanelAuth,
    Extension(state): Extension<ResourceState>,
    Path((id, name, related_id)): Path<(String, String, String)>,
) -> AdminResult<Response> {
    if !state.resource.can(&jwt.claims, Action::Update) {
        return Err(AdminError::Forbidden);
    }
    state
        .resource
        .detach_related(&ctx.db, &id, &name, &related_id)
        .await?;
    render_related_list(&v, &state, &ctx.db, &id, &name, 1, "").await
}

/// Find a declared has-one relation by name.
fn has_one_relation(state: &ResourceState, name: &str) -> AdminResult<HasOneConfigView> {
    state
        .resource
        .has_one_relations()
        .into_iter()
        .find(|relation| relation.name == name)
        .ok_or(AdminError::NotFound)
}

/// Template data for the has-one related-record card.
fn related_one_card_data(
    state: &ResourceState,
    parent_id: &str,
    relation: &HasOneConfigView,
    record: Option<RecordView>,
) -> serde_json::Value {
    let base = format!(
        "{}/{}/relation/{}",
        state.base_url(),
        parent_id,
        relation.name
    );
    let rows: Vec<serde_json::Value> = record
        .as_ref()
        .map(|record| {
            record
                .cells
                .iter()
                .zip(&relation.columns)
                .map(|(cell, column)| {
                    serde_json::json!({
                        "label": column.label,
                        "value": cell.value,
                        "kind": cell.kind,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    serde_json::json!({
        "name": relation.name,
        "label": relation.label,
        "record_id": record.as_ref().map(|record| record.id.clone()),
        "rows": rows,
        "record_path": relation.record_path,
        "card_url": format!("{base}/card"),
        "form_url": format!("{base}/form"),
    })
}

/// Render the has-one related-record card for `parent_id`.
async fn render_related_one_card(
    v: &TeraView,
    state: &ResourceState,
    db: &DatabaseConnection,
    parent_id: &str,
    name: &str,
) -> AdminResult<Response> {
    let relation = has_one_relation(state, name)?;
    let record = state.resource.related_one(db, parent_id, name).await?;
    views::render_template(
        v,
        views::RELATED_ONE_CARD_FRAGMENT,
        related_one_card_data(state, parent_id, &relation, record),
    )
}

/// Render the has-one create/edit form for `parent_id`.
///
/// With `input` (a rejected submission) the submitted values and errors are
/// shown; otherwise the existing related record, when present, is prefilled.
async fn render_related_one_form(
    v: &TeraView,
    state: &ResourceState,
    db: &DatabaseConnection,
    parent_id: &str,
    name: &str,
    input: Option<&FormInput>,
    errors: &[FieldError],
) -> AdminResult<Response> {
    let relation = has_one_relation(state, name)?;
    let record = state.resource.related_one(db, parent_id, name).await?;
    let mut fields = state.resource.related_one_fields(name)?;
    if let Some(input) = input {
        fields = ResourceState::merge_fields(fields, &input.to_form_values(), errors);
    } else if let Some(record) = &record {
        fields = ResourceState::merge_fields(fields, &record.to_form_values(), errors);
    }

    let base = format!(
        "{}/{}/relation/{}",
        state.base_url(),
        parent_id,
        relation.name
    );
    let multipart = fields.iter().any(|field| field.kind == FieldKind::File);
    views::render_template(
        v,
        views::RELATED_ONE_FORM_FRAGMENT,
        serde_json::json!({
            "name": relation.name,
            "title": if record.is_some() {
                format!("Edit {}", relation.label)
            } else {
                format!("New {}", relation.label)
            },
            "fields": fields,
            "errors": errors,
            "multipart": multipart,
            "uploads_base": format!("{}/uploads", state.base_url()),
            "card_url": format!("{base}/card"),
            "save_url": format!("{base}/save"),
        }),
    )
}

/// GET the has-one related-record card (fragment).
async fn related_one_card(
    State(ctx): State<AppContext>,
    ViewEngine(v): ViewEngine<TeraView>,
    jwt: PanelAuth,
    Extension(state): Extension<ResourceState>,
    Path((id, name)): Path<(String, String)>,
) -> AdminResult<Response> {
    if !state.resource.can_select_relation(&jwt.claims, &name) {
        return Err(AdminError::Forbidden);
    }
    render_related_one_card(&v, &state, &ctx.db, &id, &name).await
}

/// GET the has-one create/edit form (fragment).
async fn related_one_form(
    State(ctx): State<AppContext>,
    ViewEngine(v): ViewEngine<TeraView>,
    jwt: PanelAuth,
    Extension(state): Extension<ResourceState>,
    Path((id, name)): Path<(String, String)>,
) -> AdminResult<Response> {
    if !state.resource.can_select_relation(&jwt.claims, &name) {
        return Err(AdminError::Forbidden);
    }
    render_related_one_form(&v, &state, &ctx.db, &id, &name, None, &[]).await
}

/// POST create or update the has-one related record; answers the refreshed
/// card, or the form again with validation errors.
async fn related_one_save(
    State(ctx): State<AppContext>,
    ViewEngine(v): ViewEngine<TeraView>,
    jwt: PanelAuth,
    Extension(state): Extension<ResourceState>,
    Path((id, name)): Path<(String, String)>,
    AdminForm { mut input }: AdminForm,
) -> AdminResult<Response> {
    if !state.resource.can(&jwt.claims, Action::Update) {
        return Err(AdminError::Forbidden);
    }
    let upload_errors = store_uploads(
        &ctx,
        &state.resource.related_one_fields(&name)?,
        &uploads_prefix(&state.panel.path, state.resource.slug()),
        &mut input,
    )
    .await;
    let outcome = if upload_errors.is_empty() {
        state
            .resource
            .save_related_one(&ctx.db, &id, &name, &input)
            .await?
    } else {
        FormOutcome::Invalid(upload_errors)
    };
    match outcome {
        FormOutcome::Invalid(errors) => {
            let response =
                render_related_one_form(&v, &state, &ctx.db, &id, &name, Some(&input), &errors)
                    .await?;
            with_status(response, StatusCode::UNPROCESSABLE_ENTITY)
        }
        FormOutcome::Created(_) | FormOutcome::Updated => {
            render_related_one_card(&v, &state, &ctx.db, &id, &name).await
        }
    }
}

/// Render one related-records section: related table + optional attach search.
#[allow(clippy::too_many_arguments)]
async fn render_related_section(
    v: &TeraView,
    state: &ResourceState,
    db: &DatabaseConnection,
    parent_id: &str,
    name: &str,
    label: &str,
    allow_attach: bool,
    columns: Vec<crate::resource::ColumnView>,
    record_path: Option<String>,
    can_detach: bool,
) -> AdminResult<String> {
    let page_data = state
        .resource
        .related_page(
            db,
            parent_id,
            name,
            1,
            crate::resource::DEFAULT_PER_PAGE,
            "",
        )
        .await?;
    let list_html = v
        .render(
            views::RELATED_LIST_FRAGMENT,
            related_list_data(
                state,
                parent_id,
                name,
                label,
                columns,
                record_path,
                can_detach,
                page_data,
                "",
            ),
        )
        .map_err(|err| AdminError::internal(err.to_string()))?;
    v.render(
        views::RELATED_SECTION_TEMPLATE,
        serde_json::json!({
            "name": name,
            "label": label,
            "allow_attach": allow_attach,
            "attach_search_url": format!(
                "{}/{}/relation/{}/attach-search",
                state.base_url(),
                parent_id,
                name
            ),
            "list_html": list_html,
        }),
    )
    .map_err(|err| AdminError::internal(err.to_string()))
}

/// Pre-render the related-records sections of the edit page.
async fn related_sections(
    v: &TeraView,
    state: &ResourceState,
    db: &DatabaseConnection,
    parent_id: &str,
) -> AdminResult<serde_json::Value> {
    let mut sections = Vec::new();
    for relation in state.resource.has_one_relations() {
        let record = state
            .resource
            .related_one(db, parent_id, &relation.name)
            .await?;
        let card_html = v
            .render(
                views::RELATED_ONE_CARD_FRAGMENT,
                related_one_card_data(state, parent_id, &relation, record),
            )
            .map_err(|err| AdminError::internal(err.to_string()))?;
        sections.push(card_html);
    }
    for relation in state.resource.has_many_relations() {
        sections.push(
            render_related_section(
                v,
                state,
                db,
                parent_id,
                &relation.name,
                &relation.label,
                relation.allow_attach,
                relation.columns,
                relation.record_path,
                false,
            )
            .await?,
        );
    }
    for relation in state.resource.belongs_to_many_relations() {
        sections.push(
            render_related_section(
                v,
                state,
                db,
                parent_id,
                &relation.name,
                &relation.label,
                relation.allow_attach,
                relation.columns,
                relation.record_path,
                true,
            )
            .await?,
        );
    }
    Ok(serde_json::json!(sections))
}

#[cfg(test)]
mod tests {
    use super::csv_escape;

    #[test]
    fn csv_escape_neutralizes_formula_prefixes() {
        assert_eq!(csv_escape("=1+1"), "'=1+1");
        assert_eq!(csv_escape("+cmd|'/C calc'!A0"), "'+cmd|'/C calc'!A0");
        assert_eq!(csv_escape("-2+3"), "'-2+3");
        assert_eq!(csv_escape("@SUM(1+1)"), "'@SUM(1+1)");
        assert_eq!(csv_escape("\t123"), "'\t123");
        assert_eq!(csv_escape("\r123"), "\"'\r123\"");
        assert_eq!(csv_escape("-inf"), "'-inf");
        assert_eq!(csv_escape("+NaN"), "'+NaN");
    }

    #[test]
    fn csv_escape_preserves_numbers_and_normal_text() {
        assert_eq!(csv_escape("-5000"), "-5000");
        assert_eq!(csv_escape("+42.5"), "+42.5");
        assert_eq!(csv_escape("-3.14e-2"), "-3.14e-2");
        assert_eq!(csv_escape("hello"), "hello");
        assert_eq!(csv_escape(""), "");
    }

    #[test]
    fn csv_escape_quotes_special_characters_after_neutralization() {
        assert_eq!(csv_escape("=SUM(\"A1\")"), "\"'=SUM(\"\"A1\"\")\"");
        assert_eq!(csv_escape("=1,2"), "\"'=1,2\"");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_escape("line1\nline2"), "\"line1\nline2\"");
    }
}
