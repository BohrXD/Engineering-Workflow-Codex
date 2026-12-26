package ew_action
import rego.v1

# Extends I17 without granting additional actions.
default permitted := false
permitted if {
    data.ew.approved
    input.effect in {"read", "copy", "install", "external", "controlled"}
    input.scopeType == "project"
    input.effect != "install"
    input.action != "INSTALL"
    valid_effect
}
permitted if {
    data.ew.approved
    input.scopeType == "setup"
    [input.action, input.effect] in {["INSTALL","install"], ["RESTORE","install"], ["READ","read"], ["INSPECT","read"]}
}

valid_effect if {
    input.action in {"READ","INSPECT","AUDIT","PLAN","DESIGN","REVIEW","READINESS","REPORT","DIAGNOSE","LOOKUP"}
    input.effect == "read"
}
valid_effect if {
    input.action in {"WRITE","REPAIR","PREPARE","IMPLEMENT","INTEGRATE","DISPATCH","TEST","VERIFY","VERIFY_FIX","TRIAL","RESUME","CONSULT","PACKAGE","REPLY","CONSUME","CLOSE"}
    input.effect == "copy"
}
valid_effect if {
    input.action in {"TRANSMIT","PUBLIC_QUERY","EXPORT"}
    input.effect == "external"
    input.separate == true
}
valid_effect if {
    input.action in {"WRITE","KNOWLEDGE_WRITE","PROMOTE"}
    input.effect == "controlled"
    input.separate == true
}
