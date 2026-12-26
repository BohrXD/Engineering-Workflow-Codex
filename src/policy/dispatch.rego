package ew
import rego.v1

# The input originates from the controller's locked snapshot. Never pass
# user or worker fields through as controller evidence.
default approved := false

valid_prerequisites if {
    every key in input.required {
        receipt := input.proofs[key]
        receipt.status == "VERIFIED"
        receipt.current == true
        receipt.producer == key
        regex.match("^[0-9a-f]{64}$", receipt.artifact)
    }
}

allowed_mode if {
    input.action in {"READ","INSPECT","AUDIT","PLAN","DESIGN","REVIEW","READINESS","REPORT","DIAGNOSE","LOOKUP"}
    input.phase in {"audit","design","implement","verify"}
}
allowed_mode if {
    input.action in {"WRITE","REPAIR","TRANSMIT","PREPARE","IMPLEMENT","INTEGRATE","DISPATCH","REPLY","CONSUME","CLOSE","EXPORT","INSTALL","RESTORE","PACKAGE","PROMOTE","KNOWLEDGE_WRITE"}
    input.phase == "implement"
    input.review == "PASS"
    input.isolated == true
}
allowed_mode if {
    input.action in {"TEST","VERIFY","VERIFY_FIX","TRIAL","RESUME","CONSULT"}
    input.phase in {"implement","verify"}
    input.review == "PASS"
    input.isolated == true
}
allowed_mode if {
    input.action == "PUBLIC_QUERY"
    input.phase in {"audit","design","implement","verify"}
    data.ew_egress.allow == true
}

approved if {
    input.action in input.scope
    input.live == true
    input.current == true
    input.budget == true
    input.resourcesFree == true
    input.inputVerified == true
    input.hostVerified == true
    input.stopped == false
    input.held == false
    input.disputes == []
    input.missing == []
    valid_prerequisites
    allowed_mode
}

reasons := [] if approved
else := ["POLICY"]

decision := {"action":input.action,"scope":input.scope,"epoch":input.epoch,"reason":reasons,"allowed":approved}

