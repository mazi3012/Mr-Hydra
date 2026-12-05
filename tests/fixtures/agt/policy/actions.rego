package hydra

import rego.v1

default verdict := {
	"decision": "deny",
	"reason": "no_matching_rule",
	"message": "No policy rule allowed this action",
}

tool_name := input.snapshot.tool_call.name
arguments := input.policy_target.value

verdict := {
	"decision": "allow",
	"reason": "payment_allowed",
	"message": "Payment allowed",
} if {
	tool_name == "payment.create"
	arguments.vendor == "Acme"
	arguments.amount <= 10000
}

verdict := {
	"decision": "deny",
	"reason": "payment_limit",
	"message": "Payment exceeds the configured limit",
} if {
	tool_name == "payment.create"
	arguments.vendor == "Acme"
	arguments.amount > 10000
}

verdict := {
	"decision": "deny",
	"reason": "unknown_vendor",
	"message": sprintf("Vendor %v is not approved", [arguments.vendor]),
} if {
	tool_name == "payment.create"
	arguments.vendor != "Acme"
}

verdict := {
	"decision": "deny",
	"reason": "daily_limit",
	"message": "Daily aggregate limit exceeded",
} if {
	tool_name == "payment.create"
	total := object.get(input.snapshot.hydra_context.counters, "payment.create.daily_total_minor", 0)
	total + arguments.amount > 50000
}

verdict := {
	"decision": "deny",
	"reason": "dangerous_shell",
	"message": "Shell command is blocked",
} if {
	tool_name == "shell.exec"
	contains(lower(arguments.command), "rm -rf")
}
