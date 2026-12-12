//! Hydra rules/caps engine tests (PRD §4.4, §4.6 steps 4–7, §4.7 static
//! half, §5 Phase 2.3): strict `rules.yaml` loading (T05), §4.6 precedence
//! with decisive-rule reporting, type-strict operators, missing-optional
//! `rule_error` (T24), static currency-scoped caps, message sanitization
//! + `llm_reason` fallback (T04), and `rule_set_hash` sensitivity.

use hydra_core::{ActionRequest, Decision, RequestId};
use hydra_policy::{rule_set_hash, AgtAdapter, HydraConfig, Ruleset};
use serde_json::json;

/// `hydra.yaml` §4.2 shape (as in `config_spike`) plus an optional
/// `memo` param so T24 rules can reference a legitimately-absent field.
fn config_yaml() -> &'static str {
    "version: 1\ndata_dir: ./.hydra\nhead_path: ./.hydra/head.json\nlisten: 127.0.0.1:8080\nagt_policy: policies/agt.yaml\nrules: policies/rules.yaml\n\nactions:\n  payment.create:\n    default: deny\n    connector: ledger\n    params:\n      amount_minor: { type: integer, required: true }\n      currency: { type: string, required: true }\n      vendor: { type: string, required: true }\n      memo: { type: string, required: false }\n\nconnectors:\n  ledger:\n    kind: mock\n    idempotent: true\n\ncontext:\n  approved_vendors: [Acme, Globex]\n"
}

/// The §4.4 example rules, verbatim (no caps — cap tests use their own).
fn prd_rules_yaml() -> &'static str {
    "version: 1\nrules:\n  - id: unknown-vendor\n    applies_to: payment.create\n    priority: 10\n    when:\n      all:\n        - { field: params.vendor, op: not_in, value_from: context.approved_vendors }\n    effect: deny\n    message: \"Vendor {params.vendor} is not approved\"\n    llm_message: \"This vendor is not approved\"\n\n  - id: large-payment\n    applies_to: payment.create\n    priority: 20\n    when:\n      all:\n        - { field: params.amount_minor, op: gt, value: 1000000 }\n    effect: require_approval\n    message: \"Large payment needs approval\"\n    llm_message: \"Payment requires human approval\"\n\n  - id: normal-payment\n    applies_to: payment.create\n    priority: 100\n    when:\n      all:\n        - { field: params.amount_minor, op: lte, value: 1000000 }\n    effect: allow\n    message: \"Within limit\"\n"
}

/// §4.4 rules plus the §4.4 cap.
fn prd_rules_with_cap_yaml() -> String {
    format!(
        "{prd_rules}caps:\n  - id: daily-payments\n    applies_to: payment.create\n    sum: params.amount_minor\n    window: 24h\n    limit: 5000000\n    currency: INR\n    message: \"Daily payment limit reached\"\n",
        prd_rules = prd_rules_yaml()
    )
}

/// §4.3 capability profile allowing `payment.create` (AGT fall-through
/// allow for registered types — Hydra rules/default decide afterwards).
fn agt_allow_all_yaml() -> &'static str {
    "version: \"1.0\"\nagent: hydra\npolicies:\n  - name: action-gate\n    type: capability\n    allowed_actions: [\"payment.create\"]\n"
}

fn config() -> HydraConfig {
    HydraConfig::parse(config_yaml()).expect("fixture config must parse")
}

fn ruleset(rules_yaml: &str) -> Ruleset {
    Ruleset::parse(rules_yaml, &config()).expect("fixture rules must parse")
}

fn agt_allow() -> AgtAdapter {
    AgtAdapter::load_from_yaml(agt_allow_all_yaml()).expect("fixture AGT profile must load")
}

fn payment(amount_minor: i64, vendor: &str) -> ActionRequest {
    ActionRequest::new(
        RequestId::parse("req-rules-1").expect("valid request id"),
        "payment.create".to_owned(),
        json!({
            "amount_minor": amount_minor,
            "currency": "INR",
            "vendor": vendor,
        }),
    )
    .expect("fixture action must validate")
}

// ---------------------------------------------------------------------
// §4.4 example, end to end (steps 3–7).
// ---------------------------------------------------------------------

#[test]
fn prd_example_approved_small_payment_allows() {
    let eval = ruleset(prd_rules_yaml()).evaluate(&config(), &agt_allow(), &payment(500, "Acme"));
    assert_eq!(eval.decision, Decision::Allow);
    assert_eq!(eval.rule_id, "normal-payment");
    assert_eq!(eval.matched_rules, ["normal-payment"]);
    assert_eq!(eval.reason, "Within limit");
    // normal-payment has no llm_message → §4.4 fallback for allows.
    assert_eq!(eval.llm_reason, "Allowed");
}

#[test]
fn prd_example_large_payment_needs_approval() {
    let eval =
        ruleset(prd_rules_yaml()).evaluate(&config(), &agt_allow(), &payment(2_000_000, "Acme"));
    assert_eq!(eval.decision, Decision::NeedsApproval);
    assert_eq!(eval.rule_id, "large-payment");
    assert_eq!(eval.matched_rules, ["large-payment"]);
    assert_eq!(eval.reason, "Large payment needs approval");
    assert_eq!(eval.llm_reason, "Payment requires human approval");
}

#[test]
fn prd_example_unknown_vendor_denies_with_rendered_reason() {
    let eval =
        ruleset(prd_rules_yaml()).evaluate(&config(), &agt_allow(), &payment(500, "EvilCorp"));
    assert_eq!(eval.decision, Decision::Deny);
    assert_eq!(eval.rule_id, "unknown-vendor");
    assert_eq!(eval.reason, "Vendor EvilCorp is not approved");
    assert_eq!(eval.llm_reason, "This vendor is not approved");
    // normal-payment also matches the amount; both are listed (§4.4),
    // deny is decisive (§4.6 step 4).
    assert_eq!(eval.matched_rules, ["unknown-vendor", "normal-payment"]);
}

#[test]
fn prd_example_boundary_amount_lte_allows_gt_needs_approval() {
    let rules = ruleset(prd_rules_yaml());
    let at = rules.evaluate(&config(), &agt_allow(), &payment(1_000_000, "Acme"));
    assert_eq!(at.decision, Decision::Allow, "lte boundary must allow");
    let over = rules.evaluate(&config(), &agt_allow(), &payment(1_000_001, "Acme"));
    assert_eq!(
        over.decision,
        Decision::NeedsApproval,
        "gt past boundary must approve"
    );
}

// ---------------------------------------------------------------------
// §4.6 precedence + decisive-rule reporting (owner decision 2026-12-12).
// ---------------------------------------------------------------------

#[test]
fn deny_rule_beats_lower_priority_allow() {
    // Allow rule evaluates FIRST (lower priority number) but a later
    // deny match still decides, and the deny rule is reported.
    let rules = ruleset(
        "version: 1\nrules:\n  - id: allow-first\n    applies_to: payment.create\n    priority: 1\n    when:\n      all:\n        - { field: params.amount_minor, op: lte, value: 1000000 }\n    effect: allow\n    message: \"early allow\"\n  - id: deny-later\n    applies_to: payment.create\n    priority: 50\n    when:\n      all:\n        - { field: params.vendor, op: eq, value: \"BlockedCo\" }\n    effect: deny\n    message: \"later deny\"\n",
    );
    let action = ActionRequest::new(
        RequestId::parse("req-prec-1").unwrap(),
        "payment.create".to_owned(),
        json!({"amount_minor": 100, "currency": "INR", "vendor": "BlockedCo"}),
    )
    .unwrap();
    let eval = rules.evaluate(&config(), &agt_allow(), &action);
    assert_eq!(eval.decision, Decision::Deny);
    assert_eq!(eval.rule_id, "deny-later");
    assert_eq!(eval.reason, "later deny");
    assert_eq!(eval.llm_reason, "Blocked by policy");
    assert_eq!(eval.matched_rules, ["allow-first", "deny-later"]);
}

#[test]
fn require_approval_rule_beats_allow_rule() {
    // §4.6 step 4: any require_approval beats any allow regardless of
    // priority; the require_approval rule is decisive and reported.
    let rules = ruleset(
        "version: 1\nrules:\n  - id: allow-first\n    applies_to: payment.create\n    priority: 1\n    when:\n      all:\n        - { field: params.amount_minor, op: lte, value: 1000000 }\n    effect: allow\n    message: \"early allow\"\n  - id: approve-later\n    applies_to: payment.create\n    priority: 50\n    when:\n      all:\n        - { field: params.amount_minor, op: gt, value: 500 }\n    effect: require_approval\n    message: \"needs a human\"\n",
    );
    let eval = rules.evaluate(&config(), &agt_allow(), &payment(600, "Acme"));
    assert_eq!(eval.decision, Decision::NeedsApproval);
    assert_eq!(eval.rule_id, "approve-later");
    assert_eq!(eval.matched_rules, ["allow-first", "approve-later"]);
}

#[test]
fn equal_priority_ties_break_by_id() {
    let rules = ruleset(
        "version: 1\nrules:\n  - id: zebra\n    applies_to: payment.create\n    priority: 10\n    when:\n      all:\n        - { field: params.amount_minor, op: gte, value: 0 }\n    effect: allow\n    message: \"zebra\"\n  - id: alpha\n    applies_to: payment.create\n    priority: 10\n    when:\n      all:\n        - { field: params.amount_minor, op: gte, value: 0 }\n    effect: allow\n    message: \"alpha\"\n",
    );
    let eval = rules.evaluate(&config(), &agt_allow(), &payment(1, "Acme"));
    assert_eq!(eval.matched_rules, ["alpha", "zebra"]);
    assert_eq!(
        eval.rule_id, "alpha",
        "first decisive rule in id order reported"
    );
}

#[test]
fn no_matching_rule_falls_back_to_action_default() {
    // Empty ruleset (rules key absent): fixture default is deny.
    let eval = Ruleset::parse("version: 1\n", &config()).unwrap().evaluate(
        &config(),
        &agt_allow(),
        &payment(100, "Acme"),
    );
    assert_eq!(eval.decision, Decision::Deny);
    assert_eq!(eval.rule_id, "default");
    assert!(eval.matched_rules.is_empty());
    assert_eq!(eval.llm_reason, "Blocked by policy");
}

// ---------------------------------------------------------------------
// Operators (§4.4): eq/ne/gt/gte/lt/lte/in/not_in, case-sensitive.
// ---------------------------------------------------------------------

fn single_rule_yaml(cond: &str, effect: &str) -> String {
    format!(
        "version: 1\nrules:\n  - id: probe\n    applies_to: payment.create\n    priority: 10\n    when:\n      all:\n        - {cond}\n    effect: {effect}\n    message: \"probe\"\n"
    )
}

#[test]
fn operator_eq_ne_in_not_in() {
    let cfg = config();

    let eq = ruleset(&single_rule_yaml(
        "{ field: params.vendor, op: eq, value: \"Acme\" }",
        "deny",
    ));
    assert_eq!(
        eq.evaluate(&cfg, &agt_allow(), &payment(1, "Acme"))
            .decision,
        Decision::Deny
    );
    assert_eq!(
        eq.evaluate(&cfg, &agt_allow(), &payment(1, "Globex"))
            .decision,
        Decision::Deny,
        "no match -> fixture default deny (rule_id default distinguishes)"
    );
    assert_eq!(
        eq.evaluate(&cfg, &agt_allow(), &payment(1, "Globex"))
            .rule_id,
        "default"
    );

    let ne = ruleset(&single_rule_yaml(
        "{ field: params.vendor, op: ne, value: \"Acme\" }",
        "deny",
    ));
    assert_eq!(
        ne.evaluate(&cfg, &agt_allow(), &payment(1, "Globex"))
            .rule_id,
        "probe"
    );

    let in_list = ruleset(&single_rule_yaml(
        "{ field: params.vendor, op: in, value: [\"Acme\", \"Globex\"] }",
        "deny",
    ));
    assert_eq!(
        in_list
            .evaluate(&cfg, &agt_allow(), &payment(1, "Globex"))
            .rule_id,
        "probe"
    );
    assert_eq!(
        in_list
            .evaluate(&cfg, &agt_allow(), &payment(1, "EvilCorp"))
            .rule_id,
        "default"
    );

    let not_in_ctx = ruleset(&single_rule_yaml(
        "{ field: params.vendor, op: not_in, value_from: context.approved_vendors }",
        "deny",
    ));
    assert_eq!(
        not_in_ctx
            .evaluate(&cfg, &agt_allow(), &payment(1, "EvilCorp"))
            .rule_id,
        "probe"
    );
    assert_eq!(
        not_in_ctx
            .evaluate(&cfg, &agt_allow(), &payment(1, "Acme"))
            .rule_id,
        "default"
    );
}

#[test]
fn string_comparison_is_case_sensitive() {
    let rules = ruleset(&single_rule_yaml(
        "{ field: params.vendor, op: eq, value: \"acme\" }",
        "deny",
    ));
    let eval = rules.evaluate(&config(), &agt_allow(), &payment(1, "Acme"));
    assert_eq!(eval.rule_id, "default", "\"Acme\" must not match \"acme\"");
}

#[test]
fn when_all_is_a_conjunction() {
    let rules = ruleset(
        "version: 1\nrules:\n  - id: both\n    applies_to: payment.create\n    priority: 10\n    when:\n      all:\n        - { field: params.amount_minor, op: gt, value: 100 }\n        - { field: params.vendor, op: eq, value: \"Acme\" }\n    effect: deny\n    message: \"both\"\n",
    );
    assert_eq!(
        rules
            .evaluate(&config(), &agt_allow(), &payment(200, "Acme"))
            .rule_id,
        "both"
    );
    assert_eq!(
        rules
            .evaluate(&config(), &agt_allow(), &payment(50, "Acme"))
            .rule_id,
        "default",
        "second condition fails -> whole rule misses"
    );
    assert_eq!(
        rules
            .evaluate(&config(), &agt_allow(), &payment(200, "Globex"))
            .rule_id,
        "default"
    );
}

// ---------------------------------------------------------------------
// AGT interaction (§4.6 step 3): deny short-circuits; approval recorded.
// ---------------------------------------------------------------------

#[test]
fn agt_deny_short_circuits_before_rules() {
    // Real agentmesh 4.0.0 schema (cf. agt_spike.rs): a capability rule
    // with denied_actions + conditions denies when the param-derived
    // context matches (vendor == EvilCorp). The pinned engine is
    // first-match in rule order, so the conditioned deny leads.
    let agt = AgtAdapter::load_from_yaml(
        "version: \"1.0\"\nagent: hydra\npolicies:\n  - name: evil-vendor-denied\n    type: capability\n    denied_actions: [\"payment.create\"]\n    conditions:\n      vendor: EvilCorp\n  - name: gate\n    type: capability\n    allowed_actions: [\"payment.create\"]\n",
    )
    .expect("fixture AGT profile must load");
    let eval = ruleset(prd_rules_yaml()).evaluate(&config(), &agt, &payment(100, "EvilCorp"));
    assert_eq!(eval.decision, Decision::Deny);
    assert_eq!(eval.rule_id, "agt");
    assert!(
        eval.matched_rules.is_empty(),
        "rules must not run after AGT deny"
    );
    let reason = eval.agt_reason.expect("AGT deny carries a reason");
    assert!(
        reason.contains("evil-vendor-denied"),
        "AGT reason should name the rule, got: {reason}"
    );
}

#[test]
fn agt_approval_recorded_when_no_hydra_rule_decides() {
    // Real 4.0.0 schema: type: approval rule with actions + min_approvals.
    // First-match engine ordering: the approval rule leads.
    let agt = AgtAdapter::load_from_yaml(
        "version: \"1.0\"\nagent: hydra\npolicies:\n  - name: payments-need-human\n    type: approval\n    actions: [\"payment.create\"]\n    min_approvals: 1\n  - name: gate\n    type: capability\n    allowed_actions: [\"payment.create\"]\n",
    )
    .expect("fixture AGT profile must load");
    // No Hydra rule matches this amount/vendor combination path:
    // use an empty ruleset so only the AGT approval + default remain.
    let rules = Ruleset::parse("version: 1\n", &config()).unwrap();
    let eval = rules.evaluate(&config(), &agt, &payment(100, "Acme"));
    assert_eq!(eval.decision, Decision::NeedsApproval);
    assert_eq!(eval.rule_id, "agt");
    let reason = eval.agt_reason.expect("AGT approval carries a reason");
    assert!(
        reason.contains("payments-need-human"),
        "AGT reason should name the rule, got: {reason}"
    );
}

#[test]
fn unloaded_agt_denies_as_agt() {
    let eval = ruleset(prd_rules_yaml()).evaluate(
        &config(),
        &AgtAdapter::unloaded(),
        &payment(100, "Acme"),
    );
    assert_eq!(eval.decision, Decision::Deny);
    assert_eq!(eval.rule_id, "agt");
}

// ---------------------------------------------------------------------
// T24: missing *optional* field referenced by a rule -> rule_error.
// ---------------------------------------------------------------------

#[test]
fn missing_optional_field_is_rule_error_not_invalid_action() {
    // `memo` is declared optional in the fixture config; the action
    // omits it, the rule references it -> deny rule_error (§4.6 step 6).
    let rules = ruleset(&single_rule_yaml(
        "{ field: params.memo, op: eq, value: \"x\" }",
        "deny",
    ));
    let eval = rules.evaluate(&config(), &agt_allow(), &payment(100, "Acme"));
    assert_eq!(eval.decision, Decision::Deny);
    assert_eq!(eval.rule_id, "rule_error");
    assert_eq!(eval.llm_reason, "Blocked by policy");
}

#[test]
fn present_optional_field_evaluates_normally() {
    let rules = ruleset(&single_rule_yaml(
        "{ field: params.memo, op: eq, value: \"x\" }",
        "deny",
    ));
    let action = ActionRequest::new(
        RequestId::parse("req-t24-ok").unwrap(),
        "payment.create".to_owned(),
        json!({"amount_minor": 100, "currency": "INR", "vendor": "Acme", "memo": "x"}),
    )
    .unwrap();
    let eval = rules.evaluate(&config(), &agt_allow(), &action);
    assert_eq!(eval.rule_id, "probe");
}

#[test]
fn ordering_op_on_string_field_is_rule_error() {
    // Type mismatch at evaluation (§4.6 step 6) — the loader cannot
    // know the runtime type of an `any`-typed param, and even a
    // string-declared param reaches here only via a hand-built request.
    let rules = ruleset(&single_rule_yaml(
        "{ field: params.vendor, op: gt, value: 5 }",
        "deny",
    ));
    let eval = rules.evaluate(&config(), &agt_allow(), &payment(100, "Acme"));
    assert_eq!(eval.decision, Decision::Deny);
    assert_eq!(eval.rule_id, "rule_error");
}

// ---------------------------------------------------------------------
// Static caps (§4.7 empty-window; §4.4 currency scoping).
// ---------------------------------------------------------------------

fn payment_inr(amount: i64) -> ActionRequest {
    payment(amount, "Acme")
}

fn payment_currency(amount: i64, currency: &str) -> ActionRequest {
    ActionRequest::new(
        RequestId::parse("req-cap-1").unwrap(),
        "payment.create".to_owned(),
        json!({"amount_minor": amount, "currency": currency, "vendor": "Acme"}),
    )
    .unwrap()
}

#[test]
fn static_cap_denies_above_limit_allows_at_limit() {
    let rules = ruleset(&prd_rules_with_cap_yaml());
    // 6_000_000 > large-payment threshold too, but caps run after
    // require_approval (not denied) and override to deny (§4.6 step 5).
    let over = rules.evaluate(&config(), &agt_allow(), &payment_inr(6_000_000));
    assert_eq!(over.decision, Decision::Deny);
    assert_eq!(over.rule_id, "cap:daily-payments");
    assert_eq!(over.reason, "Daily payment limit reached");
    assert_eq!(over.llm_reason, "Blocked by policy");

    let at = rules.evaluate(&config(), &agt_allow(), &payment_inr(5_000_000));
    assert_ne!(
        at.rule_id, "cap:daily-payments",
        "amount == limit must not deny"
    );
    assert_eq!(
        at.decision,
        Decision::NeedsApproval,
        "large-payment rule still applies"
    );
}

#[test]
fn scoped_cap_only_applies_to_its_currency() {
    let rules = ruleset(&prd_rules_with_cap_yaml());
    let usd = rules.evaluate(&config(), &agt_allow(), &payment_currency(6_000_000, "USD"));
    assert_ne!(
        usd.rule_id, "cap:daily-payments",
        "INR cap must not sum USD"
    );
    assert_eq!(usd.decision, Decision::NeedsApproval);
}

#[test]
fn unscoped_cap_covers_currencies_without_scoped_cap() {
    // INR-scoped cap (limit 5_000_000) + unscoped cap (limit 1_000):
    // USD falls to the unscoped cap; INR is covered by the scoped one.
    let yaml = format!(
        "{rules}rules: []\ncaps:\n  - id: inr-cap\n    applies_to: payment.create\n    sum: params.amount_minor\n    window: 24h\n    limit: 5000000\n    currency: INR\n    message: \"INR cap\"\n  - id: generic-cap\n    applies_to: payment.create\n    sum: params.amount_minor\n    window: 24h\n    limit: 1000\n    message: \"Generic cap\"\n",
        rules = "version: 1\n"
    );
    let rules = ruleset(&yaml);
    // Assert the static cap check directly (§4.7 empty-window semantics):
    // USD is covered only by the unscoped cap; INR only by the scoped one.
    let usd_cap = rules
        .check_caps_static(&payment_currency(2_000, "USD"))
        .expect("static check must not fault");
    assert_eq!(usd_cap.map(|c| c.id.as_str()), Some("generic-cap"));
    let inr_under = rules
        .check_caps_static(&payment_inr(2_000))
        .expect("static check must not fault");
    assert_eq!(
        inr_under, None,
        "INR 2000 is under the scoped 5_000_000 limit"
    );
    let inr_over = rules
        .check_caps_static(&payment_inr(6_000_000))
        .expect("static check must not fault");
    assert_eq!(inr_over.map(|c| c.id.as_str()), Some("inr-cap"));
}

#[test]
fn cap_with_missing_sum_param_is_rule_error() {
    let yaml = "version: 1\ncaps:\n  - id: memo-cap\n    applies_to: payment.create\n    sum: params.memo\n    window: 24h\n    limit: 1000\n    message: \"memo cap\"\n";
    // memo is declared string in the fixture -> loader must reject a
    // non-integer sum param at startup instead.
    assert!(Ruleset::parse(yaml, &config()).is_err());
}

// ---------------------------------------------------------------------
// T04: hostile values escaped/truncated in reason, absent from
// llm_reason; llm_reason fallback (§4.4).
// ---------------------------------------------------------------------

#[test]
fn hostile_vendor_is_escaped_truncated_and_kept_out_of_llm_reason() {
    // Prompt-injection-flavoured vendor: HTML + control char + long tail.
    let hostile = format!("<script>alert(1)</script>\u{0001}{}", "A".repeat(300));
    let eval = ruleset(prd_rules_yaml()).evaluate(&config(), &agt_allow(), &payment(500, &hostile));
    assert_eq!(eval.decision, Decision::Deny);
    assert_eq!(eval.rule_id, "unknown-vendor");
    // Escaped (no raw markup), control char stripped, capped at 200 chars.
    assert!(
        eval.reason.contains("&lt;script&gt;"),
        "got: {}",
        eval.reason
    );
    assert!(!eval.reason.contains("<script>"));
    assert!(!eval.reason.chars().any(char::is_control));
    assert!(
        eval.reason.chars().count() <= 200,
        "got {} chars",
        eval.reason.chars().count()
    );
    // The operator's llm_message is used verbatim-sanitized; the hostile
    // request value never reaches llm_reason (T04).
    assert_eq!(eval.llm_reason, "This vendor is not approved");
    assert!(!eval.llm_reason.contains("script"));
}

#[test]
fn llm_message_is_never_param_substituted() {
    // Even if an operator (mistakenly) puts a placeholder in llm_message,
    // request values must not flow into llm_reason.
    let rules = ruleset(
        "version: 1\nrules:\n  - id: leak-check\n    applies_to: payment.create\n    priority: 10\n    when:\n      all:\n        - { field: params.vendor, op: eq, value: \"Evil\" }\n    effect: deny\n    message: \"blocked {params.vendor}\"\n    llm_message: \"Vendor {params.vendor} blocked\"\n",
    );
    let eval = rules.evaluate(&config(), &agt_allow(), &payment(1, "Evil"));
    assert_eq!(eval.reason, "blocked Evil");
    assert_eq!(eval.llm_reason, "Vendor {params.vendor} blocked");
    assert!(!eval.llm_reason.contains("Evil"));
}

#[test]
fn llm_reason_fallback_constants() {
    // Deny winner without llm_message -> "Blocked by policy";
    // allow winner without llm_message -> "Allowed" (covered above too).
    let rules = ruleset(&single_rule_yaml(
        "{ field: params.amount_minor, op: gte, value: 0 }",
        "deny",
    ));
    let eval = rules.evaluate(&config(), &agt_allow(), &payment(1, "Acme"));
    assert_eq!(eval.decision, Decision::Deny);
    assert_eq!(eval.llm_reason, "Blocked by policy");
}

// ---------------------------------------------------------------------
// Loader strictness (T05): typos and bad cross-references fail startup.
// ---------------------------------------------------------------------

#[test]
fn loader_rejects_unknown_keys_bad_op_bad_effect_and_bad_version() {
    let cfg = config();
    // Unknown top-level key.
    assert!(Ruleset::parse("version: 1\nbogus: true\n", &cfg).is_err());
    // Unknown rule key.
    let bad_rule_key = "version: 1\nrules:\n  - id: r\n    applies_to: payment.create\n    priority: 1\n    when:\n      all:\n        - { field: params.vendor, op: eq, value: \"x\" }\n    effect: deny\n    message: \"m\"\n    bogus: 1\n";
    assert!(Ruleset::parse(bad_rule_key, &cfg).is_err());
    // Unknown condition key (typo'd operators must not silently widen).
    let bad_cond_key = "version: 1\nrules:\n  - id: r\n    applies_to: payment.create\n    priority: 1\n    when:\n      all:\n        - { field: params.vendor, op: eq, val: \"x\" }\n    effect: deny\n    message: \"m\"\n";
    assert!(Ruleset::parse(bad_cond_key, &cfg).is_err());
    // Bad op.
    assert!(Ruleset::parse(
        &single_rule_yaml(
            "{ field: params.vendor, op: contains, value: \"x\" }",
            "deny"
        ),
        &cfg
    )
    .is_err());
    // Bad effect.
    assert!(Ruleset::parse(
        &single_rule_yaml("{ field: params.vendor, op: eq, value: \"x\" }", "block"),
        &cfg
    )
    .is_err());
    // Bad version.
    assert!(Ruleset::parse("version: 2\n", &cfg).is_err());
    // Duplicate YAML keys anywhere.
    assert!(Ruleset::parse("version: 1\nversion: 1\n", &cfg).is_err());
}

#[test]
fn loader_rejects_bad_cross_references() {
    let cfg = config();
    // Unregistered applies_to.
    let bad_type = "version: 1\nrules:\n  - id: r\n    applies_to: nope.nope\n    priority: 1\n    when:\n      all:\n        - { field: params.vendor, op: eq, value: \"x\" }\n    effect: deny\n    message: \"m\"\n";
    assert!(Ruleset::parse(bad_type, &cfg).is_err());
    // Undeclared param field.
    let bad_field = single_rule_yaml("{ field: params.nope, op: eq, value: \"x\" }", "deny");
    assert!(Ruleset::parse(&bad_field, &cfg).is_err());
    // Unknown context list.
    let bad_ctx = single_rule_yaml(
        "{ field: params.vendor, op: not_in, value_from: context.nope }",
        "deny",
    );
    assert!(Ruleset::parse(&bad_ctx, &cfg).is_err());
    // Both value and value_from.
    let both = single_rule_yaml(
        "{ field: params.vendor, op: eq, value: \"x\", value_from: context.approved_vendors }",
        "deny",
    );
    assert!(Ruleset::parse(&both, &cfg).is_err());
    // Neither value nor value_from.
    let neither = single_rule_yaml("{ field: params.vendor, op: eq }", "deny");
    assert!(Ruleset::parse(&neither, &cfg).is_err());
    // Ordering op with a string literal.
    let bad_order = single_rule_yaml(
        "{ field: params.amount_minor, op: gt, value: \"lots\" }",
        "deny",
    );
    assert!(Ruleset::parse(&bad_order, &cfg).is_err());
    // Duplicate rule ids.
    let dup = "version: 1\nrules:\n  - id: r\n    applies_to: payment.create\n    priority: 1\n    when:\n      all:\n        - { field: params.vendor, op: eq, value: \"x\" }\n    effect: deny\n    message: \"m\"\n  - id: r\n    applies_to: payment.create\n    priority: 2\n    when:\n      all:\n        - { field: params.vendor, op: eq, value: \"y\" }\n    effect: deny\n    message: \"m\"\n";
    assert!(Ruleset::parse(dup, &cfg).is_err());
    // Bad cap window / unregistered cap type.
    let bad_window = "version: 1\ncaps:\n  - id: c\n    applies_to: payment.create\n    sum: params.amount_minor\n    window: soon\n    limit: 5\n    message: \"m\"\n";
    assert!(Ruleset::parse(bad_window, &cfg).is_err());
    let bad_cap_type = "version: 1\ncaps:\n  - id: c\n    applies_to: nope.nope\n    sum: params.amount_minor\n    window: 24h\n    limit: 5\n    message: \"m\"\n";
    assert!(Ruleset::parse(bad_cap_type, &cfg).is_err());
}

#[test]
fn load_rules_missing_file_aborts_startup() {
    // T05 (rules half): configured-but-missing rules.yaml aborts startup.
    let cfg_yaml =
        config_yaml().replace("policies/rules.yaml", "/nonexistent/hydra-rules/rules.yaml");
    let cfg = HydraConfig::parse(&cfg_yaml).expect("config under test must parse");
    assert!(cfg.load_rules().is_err());
}

// ---------------------------------------------------------------------
// rule_set_hash (§5 Phase 2.3): deterministic; sensitive to each input.
// ---------------------------------------------------------------------

#[test]
fn rule_set_hash_is_deterministic_and_input_sensitive() {
    let cfg = config();
    let agt = agt_allow();
    let rules = ruleset(prd_rules_yaml());
    let hash = rule_set_hash(&cfg, &agt, &rules).expect("hash must compute");

    let again = rule_set_hash(&config(), &agt_allow(), &ruleset(prd_rules_yaml()))
        .expect("hash must compute");
    assert_eq!(hash, again, "identical inputs must hash identically");
    assert_eq!(hash.len(), 64, "lowercase hex sha256");
    assert!(hash
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

    // Any byte edit to rules changes it.
    let tweaked_rules = ruleset(&prd_rules_yaml().replace("Within limit", "Within limit!"));
    assert_ne!(hash, rule_set_hash(&cfg, &agt, &tweaked_rules).unwrap());

    // Any byte edit to config changes it.
    let tweaked_cfg =
        HydraConfig::parse(&config_yaml().replace("127.0.0.1:8080", "127.0.0.1:8081"))
            .expect("tweaked config must parse");
    assert_ne!(hash, rule_set_hash(&tweaked_cfg, &agt, &rules).unwrap());

    // Any byte edit to the AGT profile changes it.
    let tweaked_agt = AgtAdapter::load_from_yaml(&agt_allow_all_yaml().replace("hydra", "hydra2"))
        .expect("tweaked profile must load");
    assert_ne!(hash, rule_set_hash(&cfg, &tweaked_agt, &rules).unwrap());
}

#[test]
fn rule_set_hash_fails_closed_without_loaded_agt() {
    let result = rule_set_hash(
        &config(),
        &AgtAdapter::unloaded(),
        &ruleset(prd_rules_yaml()),
    );
    assert!(result.is_err(), "unloaded AGT must fail closed (T05)");
}
