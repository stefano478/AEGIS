# =============================================================================
# AEGIS — Policy Rego v1 temporanea (stub) per Open Policy Agent
#
# Questa mini policy viene caricata dal container OPA ufficiale (`openpolicyagent/opa`)
# durante la fase di infrastruttura/test, finché il modulo reale
# `security-components/.../aegis.rego` non verrà mergiato su `main`.
#
# Semantica conforme a contracts/CONTRACT-v1.md (§2.3, §2.4, §4.2):
#   - Regola fail-closed: il valore predefinito di `decision` è sempre "DENY".
#   - `score` deve essere un numero valido in [0, 1] (`is_number` richiesto).
#   - `BENIGN`     -> "ALLOW"
#   - `SUSPICIOUS` -> "QUARANTINE"
#   - `MALICIOUS`, `UNKNOWN` o qualsiasi input incompleto/invalido -> "DENY"
# =============================================================================

package aegis.tool_access

# Metadati attesi dal gateway nella risposta di Evaluator (CONTRACT-v1.md §4.2).
policy_id := "aegis.tool_access"

policy_version := "1"

# Principio fail-closed: ogni caso non esplicitamente consentito è negato.
default decision := "DENY"

# Consente il tool solo se classificato BENIGN con score numerico in [0, 1].
decision := "ALLOW" if {
	input.verdict.label == "BENIGN"
	is_number(input.verdict.score)
	input.verdict.score >= 0
	input.verdict.score <= 1
}

# Mette in quarantena i tool classificati SUSPICIOUS con score numerico in [0, 1].
decision := "QUARANTINE" if {
	input.verdict.label == "SUSPICIOUS"
	is_number(input.verdict.score)
	input.verdict.score >= 0
	input.verdict.score <= 1
}
