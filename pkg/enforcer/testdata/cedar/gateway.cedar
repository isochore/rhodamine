permit (principal, action, resource);

// Block changes when integrity is low. GET and HEAD stay available.
forbid (
    principal,
    action in [Action::"http:POST", Action::"http:PUT", Action::"http:PATCH", Action::"http:DELETE"],
    resource
)
when { context.rhodamine.integrity_tier < 128 };

// Block external egress after the workload reads customer data.
forbid (
    principal,
    action,
    resource in GatewayRoute::"external-internet-egress"
)
when {
    context.rhodamine.secrecy_tier > 64 ||
    context.rhodamine.compartments.contains("CustomerPII")
};
