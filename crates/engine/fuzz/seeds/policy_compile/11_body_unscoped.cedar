forbid (principal, action, resource) when { context.surface == "ci" && context.hour_utc > 22 && principal.containment == "quarantine" };
