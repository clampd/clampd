@effect("deny") forbid (principal, action == Clampd::Action::"unknown", resource) when { principal.environment == "prod" && context.mode == "server" };
