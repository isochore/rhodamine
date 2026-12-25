package rhodamine

default allow := false

allow if not forbidden

# Block changes when integrity is low. GET and HEAD stay available.
forbidden if {
	input.action in {"http:POST", "http:PUT", "http:PATCH", "http:DELETE"}
	input.context.rhodamine.integrity_tier < 128
}

# Block external egress after the workload reads customer data.
forbidden if {
	input.resource == "external-internet-egress"
	input.context.rhodamine.secrecy_tier > 64
}

forbidden if {
	input.resource == "external-internet-egress"
	"CustomerPII" in input.context.rhodamine.compartments
}
