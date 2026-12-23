forbid (principal, action, resource) unless { context.coverage_complete } when { context.labels.contains("x") };
