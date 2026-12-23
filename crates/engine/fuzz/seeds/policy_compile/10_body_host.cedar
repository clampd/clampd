forbid (principal, action in Clampd::Action::"net", resource is Clampd::Host) when { context.labels.contains("ssrf") && !resource.approved };
