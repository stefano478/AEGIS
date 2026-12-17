package aegis.policy

import rego.v1

# Input valido riutilizzato per verificare ogni ramo della matrice e i casi fail-closed.
base_input := {
    "schema_version": 1,
    "descriptor": {
        "server_id": "server-a",
        "tool_id": "tool-a",
        "title": "Example",
        "description": "Example tool",
        "input_schema": {"type": "object"},
        "output_schema": {"type": "object"},
    },
    "fingerprint": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "verdict": {
        "label": "BENIGN",
        "score": 0.5,
        "reason_codes": [],
        "detector_version": "test-detector",
    },
    "quarantine": {
        "approved": false,
        "status": "none",
        "approval_id": null,
    },
}

# I test coprono le decisioni attese e le incoerenze che devono terminare in DENY.
test_benign_allows if {
    decision.decision == "ALLOW" with input as base_input
}

test_suspicious_without_approval_quarantines if {
    input_document := object.union(base_input, {
        "verdict": object.union(base_input.verdict, {"label": "SUSPICIOUS"}),
    })
    decision.decision == "QUARANTINE" with input as input_document
}

test_suspicious_active_approval_allows if {
    input_document := object.union(base_input, {
        "verdict": object.union(base_input.verdict, {"label": "SUSPICIOUS"}),
        "quarantine": {"approved": true, "status": "active", "approval_id": "approval-1"},
    })
    decision.decision == "ALLOW" with input as input_document
}

test_suspicious_pending_approval_quarantines if {
    input_document := object.union(base_input, {
        "verdict": object.union(base_input.verdict, {"label": "SUSPICIOUS"}),
        "quarantine": {"approved": false, "status": "pending", "approval_id": "approval-1"},
    })
    decision.decision == "QUARANTINE" with input as input_document
}

test_malicious_active_approval_denies if {
    input_document := object.union(base_input, {
        "verdict": object.union(base_input.verdict, {"label": "MALICIOUS"}),
        "quarantine": {"approved": true, "status": "active", "approval_id": "approval-1"},
    })
    decision.decision == "DENY" with input as input_document
}

test_unknown_denies if {
    input_document := object.union(base_input, {
        "verdict": object.union(base_input.verdict, {"label": "UNKNOWN"}),
    })
    decision.decision == "DENY" with input as input_document
}

test_invalid_schema_version_denies if {
    decision.decision == "DENY" with input as object.union(base_input, {"schema_version": 2})
}

test_invalid_fingerprint_denies if {
    decision.decision == "DENY" with input as object.union(base_input, {"fingerprint": "sha256:BAD"})
}

test_score_above_range_denies if {
    input_document := object.union(base_input, {
        "verdict": object.union(base_input.verdict, {"score": 1.01}),
    })
    decision.decision == "DENY" with input as input_document
}

test_non_numeric_score_denies if {
    input_document := object.union(base_input, {
        "verdict": object.union(base_input.verdict, {"score": "0.5"}),
    })
    decision.decision == "DENY" with input as input_document
}

test_incoherent_quarantine_context_denies if {
    input_document := object.union(base_input, {
        "verdict": object.union(base_input.verdict, {"label": "SUSPICIOUS"}),
        "quarantine": {"approved": true, "status": "pending", "approval_id": "approval-1"},
    })
    decision.decision == "DENY" with input as input_document
}

test_none_context_with_approval_id_denies if {
    input_document := object.union(base_input, {
        "verdict": object.union(base_input.verdict, {"label": "SUSPICIOUS"}),
        "quarantine": {"approved": false, "status": "none", "approval_id": "unexpected-id"},
    })
    decision.decision == "DENY" with input as input_document
}

test_active_context_without_approved_flag_denies if {
    input_document := object.union(base_input, {
        "verdict": object.union(base_input.verdict, {"label": "SUSPICIOUS"}),
        "quarantine": {"approved": false, "status": "active", "approval_id": "approval-1"},
    })
    decision.decision == "DENY" with input as input_document
}

test_suspicious_active_context_without_approval_id_denies if {
    input_document := object.union(base_input, {
        "verdict": object.union(base_input.verdict, {"label": "SUSPICIOUS"}),
        "quarantine": {"approved": true, "status": "active", "approval_id": null},
    })
    decision.decision == "DENY" with input as input_document
}

test_incomplete_input_denies if {
    decision.decision == "DENY" with input as {"schema_version": 1}
}

test_explicit_null_input_denies if {
    decision.decision == "DENY" with input as null
}

test_missing_input_denies if {
    decision.decision == "DENY"
}
