package aegis.policy

import rego.v1

# I metadati rendono verificabile dal client che la risposta provenga dalla policy attesa.
policy_id := "aegis.tool_access"
policy_version := "1"

deny_result := {
    "decision": "DENY",
    "policy_id": policy_id,
    "policy_version": policy_version,
}

allow_result := {
    "decision": "ALLOW",
    "policy_id": policy_id,
    "policy_version": policy_version,
}

quarantine_result := {
    "decision": "QUARANTINE",
    "policy_id": policy_id,
    "policy_version": policy_version,
}

# Il default evita risultati undefined: input assente o non valido termina sempre in DENY.
default decision := {
    "decision": "DENY",
    "policy_id": "aegis.tool_access",
    "policy_version": "1",
}

has_key(obj, key) if {
    is_object(obj)
    key in object.keys(obj)
}

# La policy accetta solo descrittori completi; gli schemi devono essere presenti anche se null.
valid_descriptor if {
    is_object(input.descriptor)
    is_string(input.descriptor.server_id)
    trim_space(input.descriptor.server_id) != ""
    is_string(input.descriptor.tool_id)
    trim_space(input.descriptor.tool_id) != ""
    is_string(input.descriptor.title)
    is_string(input.descriptor.description)
    has_key(input.descriptor, "input_schema")
    has_key(input.descriptor, "output_schema")
}

# Il formato viene validato qui; il chiamante fidato calcola il digest JCS sui campi completi.
valid_fingerprint if {
    is_string(input.fingerprint)
    regex.match("^sha256:[0-9a-f]{64}$", input.fingerprint)
}

valid_detector_version if {
    input.verdict.detector_version == null
}

valid_detector_version if {
    is_string(input.verdict.detector_version)
}

valid_reason_codes if {
    is_array(input.verdict.reason_codes)
    every reason in input.verdict.reason_codes {
        is_string(reason)
        reason != ""
    }
}

# Score, codici motivo e versione del rilevatore sono controlli di forma, non modificano la matrice.
valid_verdict if {
    is_object(input.verdict)
    input.verdict.label in {"BENIGN", "SUSPICIOUS", "MALICIOUS", "UNKNOWN"}
    is_number(input.verdict.score)
    input.verdict.score >= 0
    input.verdict.score <= 1
    valid_reason_codes
    valid_detector_version
}

# NONE e PENDING non autorizzano: flag e identificativo devono concordare con lo stato.
valid_quarantine if {
    is_object(input.quarantine)
    is_boolean(input.quarantine.approved)
    input.quarantine.approved == false
    input.quarantine.status == "none"
    input.quarantine.approval_id == null
}

# Un'approvazione ACTIVE è fidata solo con flag positivo e identificativo non vuoto.
valid_quarantine if {
    is_object(input.quarantine)
    is_boolean(input.quarantine.approved)
    input.quarantine.approved == false
    input.quarantine.status == "pending"
    input.quarantine.approval_id == null
}

valid_quarantine if {
    is_object(input.quarantine)
    is_boolean(input.quarantine.approved)
    input.quarantine.approved == false
    input.quarantine.status == "pending"
    is_string(input.quarantine.approval_id)
    input.quarantine.approval_id != ""
}

valid_quarantine if {
    is_object(input.quarantine)
    is_boolean(input.quarantine.approved)
    input.quarantine.approved == true
    input.quarantine.status == "active"
    is_string(input.quarantine.approval_id)
    input.quarantine.approval_id != ""
}

# La decisione viene calcolata solo dopo la validazione di tutti i campi obbligatori.
# Le regole decisionali sono tutte subordinate alla validazione; l'assenza di
# una regola applicabile lascia attivo il default DENY.
valid_input if {
    is_object(input)
    input.schema_version == 1
    valid_descriptor
    valid_fingerprint
    valid_verdict
    valid_quarantine
}

# MALICIOUS è sempre rifiutato, anche con approvazione ACTIVE: questa regola non
# concede eccezioni e resta separata dai rami ALLOW degli altri verdetti.
decision := deny_result if {
    valid_input
    input.verdict.label == "MALICIOUS"
}

# BENIGN può essere consentito in ogni contesto di quarantena coerente.
decision := allow_result if {
    valid_input
    input.verdict.label == "BENIGN"
}

# SUSPICIOUS diventa ALLOW esclusivamente con approvazione attiva e valida.
decision := allow_result if {
    valid_input
    input.verdict.label == "SUSPICIOUS"
    input.quarantine.approved == true
    input.quarantine.status == "active"
}

# NONE o PENDING mantengono SUSPICIOUS in quarantena senza esporre il tool.
decision := quarantine_result if {
    valid_input
    input.verdict.label == "SUSPICIOUS"
    input.quarantine.approved == false
    input.quarantine.status in {"none", "pending"}
}

# UNKNOWN non fornisce evidenza sufficiente per autorizzare il tool.
decision := deny_result if {
    valid_input
    input.verdict.label == "UNKNOWN"
}
