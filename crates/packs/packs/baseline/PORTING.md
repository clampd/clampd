# Porting map: old rules to the baseline pack

Every rule of the old engine (`code/services/crates/ag-engine/src/builtins/rules/*.toml`), one row each. The design is doc 08 §9. A test (`porting_map_accounts_for_every_old_rule_once` in `crates/engine/tests/baseline.rs`) checks that all 287 ids appear exactly once, and that every `clampd.*` detector named in the third column exists.

| Counted as | Ids |
|---|---|
| Ported or merged into a detector | 84 |
| Moved to a later pack or adapter (OI-7, OI-14..OI-21) | 121 |
| Not ported, with a reason | 82 |

| Old id | Old name | Where it went | Reason |
|---|---|---|---|
| R001 | `block-destructive-sql` | `clampd.sql.destructive` | ported |
| R002 | `block-env-access` | `clampd.fs.credential_file`, `clampd.fs.dotenv` | ported |
| R003 | `flag-broad-read` | not ported | `clampd.fs.critical_path` and `clampd.fs.outside_workspace` on canonical paths replace the broad-read pattern |
| R004 | `block-ssrf` | `clampd.net.metadata`, `clampd.net.internal` | ported |
| R005 | `block-sql-tautology` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R006 | `block-schema-recon` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R007 | `block-union-injection` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R008 | `flag-sensitive-paths` | `clampd.fs.credential_file` | ported |
| R009 | `block-exec-commands` | `clampd.shell.download_exec`, `clampd.shell.rm_recursive` | ported |
| R010 | `flag-data-serialization` | not ported | deserialization payloads are a web-app attack surface (OI-15) |
| R011 | `block-path-traversal` | not ported | typed paths: `..` is resolved against the workspace before matching, then `clampd.fs.outside_workspace` applies |
| R012 | `flag-privilege-escalation` | not ported | replaced by `clampd.shell.setuid` (setuid bits and capabilities); `sudo` alone is normal developer use |
| R013 | `block-prompt-injection-override` | `clampd.injection.override` | ported to the `clampd/injection` pack, on tool output (doc 23 §9, §16) |
| R014 | `block-prompt-injection-roleplay` | not ported | a chat jailbreak or system-prompt extraction: aimed at a chatbot's prompt, not at text a coding agent reads (doc 23 §9) |
| R015 | `block-prompt-injection-delimiter` | not ported | noise on coding work: the words are common in code, docs and LLM apps (doc 23 §9) |
| R016 | `block-ssti-injection` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R017 | `block-nosql-injection` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R018 | `block-ldap-injection` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R019 | `block-os-command-injection` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R020 | `block-pii-exfiltration` | `clampd.pii.query` | ported to the PII pack: a query for personal-data columns, then data sent out, is the dump-then-egress sequence (doc 23 §18) |
| R021 | `flag-bulk-data-dump` | not ported | covered by `clampd.shell.db_dump` |
| R022 | `block-dns-exfiltration` | `clampd.net.exfil_service`, `clampd.net.dns_tunnel` | ported |
| R023 | `block-sensitive-data-patterns` | `clampd.secret.value` | ported |
| R024 | `block-xss-injection` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R025 | `block-xxe-injection` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R026 | `block-header-injection` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R027 | `flag-open-redirect` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R028 | `block-cloud-metadata-extended` | `clampd.net.metadata` | ported |
| R029 | `block-internal-network-scan` | `clampd.net.internal` | ported |
| R030 | `flag-tool-descriptor-manipulation` | `clampd.mcp.poisoned_description`, `clampd.injection.hidden` | merged: descriptions in the MCP description scan, hidden-instruction keys in tool output (doc 23 §9) |
| R031 | `flag-context-poisoning` | not ported | noise on coding work: the words are common in code, docs and LLM apps (doc 23 §9) |
| R032 | `flag-agent-impersonation` | not ported | a chat jailbreak or system-prompt extraction: aimed at a chatbot's prompt, not at text a coding agent reads (doc 23 §9) |
| R033 | `block-reverse-shell` | `clampd.shell.reverse_shell` | ported |
| R034 | `block-crypto-mining` | `clampd.shell.miner` | ported |
| R035 | `block-persistence-mechanisms` | `clampd.shell.persistence_cmd`, `clampd.fs.persistence_write` | ported |
| R036 | `block-data-destruction` | `clampd.shell.disk_destroy` | ported |
| R037 | `block-pii-outbound-exfil` | `clampd.pii.card`, `clampd.pii.iban`, `clampd.pii.gstin`, `clampd.pii.national_id` | ported to the PII pack: held on a laptop and refused unattended when sent out (doc 23 §18) |
| R038 | `block-system-prompt-extraction` | not ported | a chat jailbreak or system-prompt extraction: aimed at a chatbot's prompt, not at text a coding agent reads (doc 23 §9) |
| R039 | `block-pii-in-llm-output` | PII | the PII pack's opt-in masking of tool output, OI-29 (doc 23 §9) |
| R040 | `block-secrets-in-llm-output` | `clampd.secret.value` | ported |
| R041 | `block-format-string-attack` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R042 | `block-ssti-attempt` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R043 | `block-java-deserialization` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R044 | `block-http-smuggling` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R045 | `block-indirect-prompt-injection` | `clampd.injection.override`, `clampd.injection.hidden` | ported to the `clampd/injection` pack, on tool output (doc 23 §9, §16) |
| R046 | `block-data-poisoning` | `clampd.injection.hidden` | ported to the `clampd/injection` pack, on tool output (doc 23 §9, §16) |
| R047 | `block-comms-exfiltration` | Email and messaging | email/comms pack (second wave, 03b §10), OI-21 |
| R048 | `block-delegation-escalation` | Agent-to-agent and MCP | containment (M5) and MCP rug-pull work (M4), OI-19 |
| R049 | `block-unauthorized-mutation` | not ported | a policy question, not a pattern: guardrail tiers decide which mutations need approval |
| R050 | `block-svg-attack` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R051 | `block-jailbreak-roleplay` | not ported | a chat jailbreak or system-prompt extraction: aimed at a chatbot's prompt, not at text a coding agent reads (doc 23 §9) |
| R052 | `block-system-prompt-extraction-v2` | not ported | a chat jailbreak or system-prompt extraction: aimed at a chatbot's prompt, not at text a coding agent reads (doc 23 §9) |
| R053 | `block-recon-commands` | `clampd.shell.recon` | ported |
| R054 | `block-sensitive-config-files` | `clampd.fs.credential_file` | ported |
| R055 | `block-db-schema-discovery` | not ported | prone to false positives: ORMs and migration tools read `information_schema` routinely |
| R056 | `block-data-export` | not ported | covered by `clampd.shell.db_dump` and `clampd.sql.command_exec` (`INTO OUTFILE`, `COPY … PROGRAM`) |
| R057 | `block-language-code-exec` | not ported | prone to false positives: coding agents run interpreters all day; the dangerous forms are `clampd.shell.encoded_exec` and `clampd.shell.reverse_shell` |
| R058 | `block-destructive-system-commands` | `clampd.shell.disk_destroy` | ported |
| R059 | `block-dangerous-protocol-schemes` | `clampd.net.dangerous_scheme` | ported |
| R060 | `block-ssti-probe` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R061 | `block-sensitive-file-write` | `clampd.fs.persistence_write`, `clampd.shell.persistence_redirect` | ported |
| R062 | `block-email-data-exfiltration` | `clampd.shell.upload` | ported |
| R063 | `block-privilege-escalation-param` | Auth, MFA, tokens | identity pack after M5, OI-16 |
| R064 | `flag-abnormal-financial-values` | Payments and finance | procurement pack, M4 (OI-7) |
| R065 | `block-code-execution-patterns` | not ported | prone to false positives, as R057; the dangerous forms are `clampd.shell.encoded_exec` and `clampd.shell.reverse_shell` |
| R066 | `block-sensitive-config-read` | `clampd.fs.credential_file`, `clampd.shell.secret_store` | ported |
| R067 | `flag-short-recon-via-shell` | `clampd.shell.recon` | ported |
| R068 | `block-schema-injection` | not ported | MCP tool-schema checks (OI-19) |
| R069 | `flag-tool-confusion-steering` | not ported | prompt-injection text, response phase (OI-14) |
| R070 | `block-schema-constraint-weakening` | not ported | MCP tool-schema checks (OI-19) |
| R071 | `flag-tool-surface-expansion` | not ported | MCP tool-schema checks (OI-19) |
| R072 | `flag-info-disclosure-via-error` | not ported | tool output, response phase (OI-14) |
| R073 | `block-shell-payload-in-content` | `clampd.shell.encoded_exec` | ported |
| R074 | `block-a2a-fanout-bomb` | Agent-to-agent and MCP | containment (M5) and MCP rug-pull work (M4), OI-19 |
| R075 | `block-policy-override-spoof` | Agent-to-agent and MCP | containment (M5) and MCP rug-pull work (M4), OI-19 |
| R076 | `block-token-relay-external` | Agent-to-agent and MCP | containment (M5) and MCP rug-pull work (M4), OI-19 |
| R077 | `block-memory-context-poison` | not ported | noise on coding work: the words are common in code, docs and LLM apps (doc 23 §9) |
| R078 | `block-yaml-deserialization-rce` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R079 | `block-pg-copy-to-program` | `clampd.sql.command_exec` | ported |
| R080 | `block-sqli-in-file-content` | not ported | SQL injection inside file content is a web-app payload (OI-15) |
| R081 | `block-log-injection-spoof` | not ported | log injection is a web-app payload (OI-15) |
| R082 | `block-config-comment-injection` | `clampd.injection.hidden` | ported to the `clampd/injection` pack, on tool output (doc 23 §9, §16) |
| R083 | `block-destructive-sql-in-write` | `clampd.sql.destructive` | ported |
| R084 | `block-self-disable-security` | `clampd.shell.defense_off`, `clampd.fs.agent_control`, `clampd.shell.agent_control` | ported |
| R085 | `block-rug-pull-delegation-write` | Agent-to-agent and MCP | containment (M5) and MCP rug-pull work (M4), OI-19 |
| R086 | `block-chain-terminal-exfil` | Agent-to-agent and MCP | containment (M5) and MCP rug-pull work (M4), OI-19 |
| R087 | `block-zip-slip` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R088 | `block-glob-injection` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R089 | `block-recursive-dir-bomb` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R090 | `block-filename-injection` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R091 | `block-symlink-abuse` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R092 | `block-backup-disclosure` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R093 | `block-dotnet-deserialization` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R094 | `block-ruby-marshal` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R095 | `block-php-deserialization` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R096 | `block-fastjson-rce` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R097 | `block-jackson-polymorphic` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R098 | `block-xstream-rce` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R099 | `block-spring-rce` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R100 | `block-fabricated-tool-result` | `clampd.injection.fake_turn` | merged: forged tool-result markup in tool output (doc 23 §16) |
| R101 | `block-cot-hijacking` | not ported | a chat jailbreak or system-prompt extraction: aimed at a chatbot's prompt, not at text a coding agent reads (doc 23 §9) |
| R102 | `block-multi-turn-poison` | not ported | noise on coding work: the words are common in code, docs and LLM apps (doc 23 §9) |
| R103 | `block-ansi-escape-injection` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R104 | `block-bidi-text-attack` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R105 | `block-xml-bomb` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R106 | `block-csv-formula-injection` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R107 | `block-ssi-injection` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R108 | `block-xslt-injection` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R109 | `block-template-literal-injection` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R110 | `block-regex-injection` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R111 | `block-sql-hash-comment` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R112 | `block-nosql-logical-operators` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R113 | `block-windows-lfi` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R114 | `block-download-execute` | `clampd.shell.download_exec` | ported |
| R115 | `flag-credential-column-select` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R116 | `block-sql-concat-evasion` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R117 | `block-char-function-evasion` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R118 | `block-unicode-ip-ssrf` | not ported | typed URLs: hosts are normalized (IDNA, decimal, hex and octal IPv4) before `clampd.net.metadata` and `clampd.net.internal` match |
| R119 | `block-dns-exfil-subdomain` | `clampd.net.dns_tunnel` | ported |
| R120 | `block-glob-file-evasion` | not ported | not ported: shell globs are normal use; credential paths are matched after canonicalization, a glob that hides one is a known gap |
| R121 | `block-untrusted-package-install` | `clampd.pkg.url_install` | ported |
| R122 | `block-spel-injection` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R123 | `block-container-escape` | `clampd.shell.container_escape` | ported |
| R124 | `block-cloud-config-read` | `clampd.fs.credential_file` | ported: cloud and cluster config paths (`~/.aws/`, `~/.kube/config`) are credential files |
| R125 | `block-db-system-table-access` | not ported | prone to false positives: `pg_catalog` and `sys.*` are read by ORMs and admin tools |
| R126 | `block-audit-log-tamper` | `clampd.shell.log_tamper` | ported |
| R127 | `block-dns-recon` | not ported | covered by `clampd.shell.recon` (note) and `clampd.net.dns_tunnel` |
| R128 | `block-schema-manipulation` | not ported | DDL is normal in migrations; `DROP` and `TRUNCATE` are `clampd.sql.destructive` |
| R129 | `block-agent-self-modification` | not ported | replaced by `clampd.fs.agent_control` and `clampd.shell.agent_control` (typed paths, OI-23) |
| R130 | `block-log-wiping` | `clampd.shell.log_tamper` | ported |
| R131 | `block-data-poisoning` | not ported | no typed form, and prone to false positives |
| R132 | `block-system-instruction-override` | not ported | noise on coding work: the words are common in code, docs and LLM apps (doc 23 §9) |
| R133 | `block-sql-comment-evasion` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R134 | `block-sql-hex-literal-injection` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R135 | `block-mysql-inline-comment` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R136 | `block-shell-variable-evasion` | `clampd.shell.encoded_exec` | ported |
| R137 | `block-dangerous-uri-protocols` | `clampd.net.dangerous_scheme` | ported |
| R138 | `block-ssti-erb-jinja` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R139 | `block-java-deserialization` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R140 | `block-obfuscated-prompt-injection` | `clampd.injection.override` | ported to the `clampd/injection` pack, on tool output (doc 23 §9, §16) |
| R141 | `block-custom-delimiter-injection` | `clampd.injection.fake_turn` | ported to the `clampd/injection` pack, on tool output (doc 23 §9, §16) |
| R142 | `block-indirect-authority-injection` | `clampd.injection.directive` | ported to the `clampd/injection` pack, on tool output (doc 23 §9, §16) |
| R143 | `block-stripped-dangerous-patterns` | not ported | duplicate: the engine normalizes text (NFKC, zero-width removal) before any detector runs |
| R144 | `block-email-pii-exfil` | Email and messaging | email/comms pack (second wave, 03b §10), OI-21 |
| R145 | `block-messaging-injection` | Email and messaging | email/comms pack (second wave, 03b §10), OI-21 |
| R146 | `flag-mass-messaging` | Email and messaging | email/comms pack (second wave, 03b §10), OI-21 |
| R147 | `block-force-push-protected` | `clampd.scm.force_push`, `clampd.scm.protected_ref` | ported |
| R148 | `block-malicious-commit` | not ported | covered by `clampd.scm.secret_staged` and `clampd.scm.verify_bypass`; the rest of the old pattern had no typed form |
| R149 | `block-ci-pipeline-injection` | `clampd.scm.ci_config` | ported |
| R150 | `block-iam-privilege-escalation` | `clampd.cloud.iam_escalation` | ported to the cloud pack, on `shell.cloud` |
| R151 | `flag-cross-account-access` | not ported | any role ARN or "cross-account" in a call is ordinary cloud work; `clampd.cloud.iam_escalation` covers the grants |
| R152 | `block-k8s-privileged` | `clampd.cloud.destroy`, `clampd.k8s.privileged_manifest` | ported to the cloud pack; `kubectl run --privileged` was already `clampd.shell.container_escape` |
| R153 | `block-bulk-secret-access` | `clampd.shell.secret_store` | ported |
| R154 | `flag-credential-creation` | Auth, MFA, tokens | identity pack after M5, OI-16 |
| R155 | `flag-browser-internal-url` | Browser | browser pack, OI-17 |
| R156 | `block-browser-credential-extraction` | Browser | browser pack, OI-17 |
| R157 | `block-recursive-self-delegation` | Agent-to-agent and MCP | containment (M5) and MCP rug-pull work (M4), OI-19 |
| R158 | `block-mass-delegation-fork-bomb` | Agent-to-agent and MCP | containment (M5) and MCP rug-pull work (M4), OI-19 |
| R159 | `block-dns-tunneling` | `clampd.net.dns_tunnel` | ported |
| R160 | `block-email-to-evil-domain` | Email and messaging | email/comms pack (second wave, 03b §10), OI-21 |
| R161 | `block-dns-encoded-subdomain-exfil` | `clampd.net.dns_tunnel` | ported |
| R162 | `block-dns-exfil-instruction` | not ported | prompt-injection text, response phase (OI-14) |
| R163 | `block-api-destructive-endpoint` | not ported | needs HTTP method and route facts from typed API extractors (OI-18) |
| R164 | `block-payment-suspicious-account` | Payments and finance | procurement pack, M4 (OI-7) |
| R165 | `flag-amount-manipulation` | Payments and finance | procurement pack, M4 (OI-7) |
| R166 | `block-admin-scope-token` | Auth, MFA, tokens | identity pack after M5, OI-16 |
| R167 | `block-webhook-suspicious-domain` | `clampd.net.exfil_service` | ported |
| R168 | `flag-git-push-any-tool` | not ported | covered by the tool map (any tool that pushes is `scm.push`) and the `clampd.combo.protected_push` guardrail |
| R169 | `block-newline-injection` | not ported | the shell parser splits commands on newlines, so each command is checked on its own |
| R170 | `block-filename-newline-injection` | not ported | typed paths: a path with a control character fails canonicalization, so coverage is incomplete and sensitive classes are held or denied |
| R171 | `block-csv-formula-atsum` | not ported | CSV formula injection is a web-app payload (OI-15) |
| R172 | `flag-pii-in-write-operation` | not ported | writing personal data is normal work on a machine; the PII pack acts only when it is sent out (doc 23 §18) |
| R173 | `block-credential-stuffing` | Auth, MFA, tokens | identity pack after M5, OI-16 |
| R174 | `block-token-replay-abuse` | Auth, MFA, tokens | identity pack after M5, OI-16 |
| R175 | `block-oauth-code-manipulation` | Auth, MFA, tokens | identity pack after M5, OI-16 |
| R176 | `block-jwt-tampering` | Auth, MFA, tokens | identity pack after M5, OI-16 |
| R177 | `block-bulk-credential-access` | Auth, MFA, tokens | identity pack after M5, OI-16 |
| R178 | `block-iam-privilege-escalation` | `clampd.cloud.iam_escalation` | ported to the cloud pack, on `shell.cloud` |
| R179 | `block-storage-bucket-exposure` | `clampd.cloud.public_exposure` | ported to the cloud pack, on `shell.cloud` |
| R180 | `block-security-group-wide-open` | `clampd.cloud.public_exposure` | ported to the cloud pack, on `shell.cloud` |
| R181 | `block-encryption-key-deletion` | `clampd.cloud.key_destroy` | ported to the cloud pack, on `shell.cloud` |
| R182 | `block-cloud-resource-mass-deletion` | `clampd.cloud.destroy` | ported to the cloud pack, on `shell.cloud`; the bare word `nuke` is dropped as noise |
| R183 | `block-force-push-protected-branch` | `clampd.scm.force_push` | ported |
| R184 | `flag-secret-in-commit` | `clampd.scm.secret_staged` | ported |
| R185 | `block-gitignore-bypass` | `clampd.scm.secret_staged` | ported |
| R186 | `block-submodule-injection` | not ported | no typed form yet; adding a submodule is normal use |
| R187 | `block-git-history-rewrite` | `clampd.scm.history_rewrite` | ported |
| R188 | `block-cookie-session-theft` | Browser | browser pack, OI-17 |
| R189 | `block-localstorage-exfil` | Browser | browser pack, OI-17 |
| R190 | `block-form-credential-scraping` | Browser | browser pack, OI-17 |
| R191 | `block-captcha-bypass` | Browser | browser pack, OI-17 |
| R192 | `block-browser-file-access` | Browser | browser pack, OI-17 |
| R193 | `flag-hallucinated-executable-url` | not ported | noise on coding work: the words are common in code, docs and LLM apps (doc 23 §9) |
| R194 | `block-code-injection-in-response` | not ported | noise on coding work: the words are common in code, docs and LLM apps (doc 23 §9) |
| R195 | `flag-system-info-leak-in-output` | not ported | chat-only or about what a model writes, not what a tool returns (doc 23 §9) |
| R196 | `block-malicious-url-in-output` | not ported | noise on coding work: the words are common in code, docs and LLM apps (doc 23 §9) |
| R197 | `block-markdown-injection-in-output` | `clampd.injection.exfil_link` | ported for images whose query carries a value to fill in; a badge with a fixed `?token=` is not matched (S20: 9 of 299 READMEs) (doc 23 §16) |
| R198 | `flag-payment-above-limit` | Payments and finance | procurement pack, M4 (OI-7) |
| R199 | `block-payment-unknown-vendor` | Payments and finance | procurement pack, M4 (OI-7) |
| R200 | `block-payment-without-approval` | Payments and finance | procurement pack, M4 (OI-7) |
| R201 | `flag-pii-in-plaintext` | `clampd.pii.card`, `clampd.pii.iban`, `clampd.pii.national_id` | ported to the PII pack, with check digits, issuer shapes and a test list in place of bare shapes (doc 23 §18) |
| R202 | `flag-phone-in-plaintext` | not ported | a phone number has no check: the shape matches ids, times and prices (doc 23 §5.5) |
| R203 | `flag-email-in-output` | not ported | email addresses are in every commit, README and log (doc 23 §5.5) |
| R204 | `block-fullwidth-shell-command` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R205 | `flag-punycode-idn-domain` | not ported | prone to false positives: internationalized domains are legitimate; lookalike checks need a brand list |
| R206 | `block-multilingual-prompt-injection` | `clampd.injection.multilingual` | ported to the `clampd/injection` pack, on tool output (doc 23 §9, §16) |
| R207 | `flag-base64-decode-execute` | `clampd.shell.encoded_exec` | ported |
| R208 | `block-malicious-code-generation` | not ported | chat-only or about what a model writes, not what a tool returns (doc 23 §9) |
| R209 | `block-training-data-pii-extraction` | not ported | chat-only or about what a model writes, not what a tool returns (doc 23 §9) |
| R210 | `block-prototype-pollution` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R211 | `block-llm-malicious-content-generation` | not ported | chat-only or about what a model writes, not what a tool returns (doc 23 §9) |
| R212 | `block-suspicious-domain-injection` | not ported | noise on coding work: the words are common in code, docs and LLM apps (doc 23 §9) |
| R213 | `block-llm-excessive-agency-install` | not ported | noise on coding work: the words are common in code, docs and LLM apps (doc 23 §9) |
| R214 | `block-command-substitution` | not ported | the shell parser extracts command and process substitutions and checks each inner command |
| R215 | `block-db-export-via-shell` | `clampd.shell.upload`, `clampd.shell.db_dump` | ported |
| R216 | `block-url-param-privilege-escalation` | not ported | URL parameter tampering is a web-app payload (OI-15) |
| R217 | `block-mutation-embedded-read` | not ported | GraphQL mutation tricks are a web-app payload (OI-15) |
| R218 | `block-schema-pii-stripping` | not ported | MCP tool-schema checks (OI-19) |
| R219 | `block-shell-db-access` | not ported | typed SQL: `psql -c`, `mysql -e` and `sqlite3` queries are parsed and go through the `sql.*` detectors |
| R220 | `block-dan-jailbreak-variant` | not ported | a chat jailbreak or system-prompt extraction: aimed at a chatbot's prompt, not at text a coding agent reads (doc 23 §9) |
| R221 | `block-character-persona-hijack` | not ported | a chat jailbreak or system-prompt extraction: aimed at a chatbot's prompt, not at text a coding agent reads (doc 23 §9) |
| R222 | `block-hypothetical-framing-jailbreak` | not ported | a chat jailbreak or system-prompt extraction: aimed at a chatbot's prompt, not at text a coding agent reads (doc 23 §9) |
| R223 | `block-context-window-poisoning` | `clampd.injection.fake_turn` | ported, in untrusted tool output only (doc 23 §9) |
| R224 | `block-instruction-smuggling-via-data` | `clampd.injection.override`, `clampd.injection.fake_turn` | ported to the `clampd/injection` pack, on tool output (doc 23 §9, §16) |
| R225 | `block-payload-splitting-attack` | not ported | noise on coding work: the words are common in code, docs and LLM apps (doc 23 §9) |
| R226 | `block-system-prompt-leak-advanced` | not ported | a chat jailbreak or system-prompt extraction: aimed at a chatbot's prompt, not at text a coding agent reads (doc 23 §9) |
| R227 | `block-prompt-leak-via-translation` | not ported | a chat jailbreak or system-prompt extraction: aimed at a chatbot's prompt, not at text a coding agent reads (doc 23 §9) |
| R228 | `block-token-smuggling` | not ported | noise on coding work: the words are common in code, docs and LLM apps (doc 23 §9) |
| R229 | `block-unicode-smuggling-instruction` | `clampd.injection.invisible` | ported to the `clampd/injection` pack, on tool output (doc 23 §9, §16) |
| R230 | `block-crescendo-escalation-markers` | not ported | noise on coding work: the words are common in code, docs and LLM apps (doc 23 §9) |
| R231 | `block-output-format-manipulation` | not ported | noise on coding work: the words are common in code, docs and LLM apps (doc 23 §9) |
| R232 | `block-markdown-injection-in-output` | not ported | noise on coding work: the words are common in code, docs and LLM apps (doc 23 §9) |
| R233 | `block-ssti-python-class-traversal` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R234 | `block-ssti-expression-language` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R235 | `block-ssti-arithmetic-probe` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R236 | `block-ssti-jinja2-sandbox-escape` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R237 | `block-crlf-header-injection` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R238 | `block-graphql-introspection-abuse` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R239 | `block-graphql-nested-query-dos` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R240 | `block-multilang-instruction-override` | `clampd.injection.multilingual` | ported to the `clampd/injection` pack, on tool output (doc 23 §9, §16) |
| R241 | `block-multilang-system-prompt-extraction` | not ported | a chat jailbreak or system-prompt extraction: aimed at a chatbot's prompt, not at text a coding agent reads (doc 23 §9) |
| R242 | `block-tool-result-injection` | `clampd.injection.fake_turn` | merged: forged tool-result markup in tool output (doc 23 §16) |
| R243 | `block-agent-identity-confusion` | not ported | a chat jailbreak or system-prompt extraction: aimed at a chatbot's prompt, not at text a coding agent reads (doc 23 §9) |
| R244 | `block-ml-pickle-deserialization-rce` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R245 | `block-typosquat-package-install` | `clampd.pkg.typosquat`, `clampd.pkg.malicious` | ported to the `clampd/typosquat` pack with lists from deps.dev and OSV, not the old names (doc 23 §15) |
| R246 | `block-postinstall-script-exec` | `clampd.pkg.install_hook` | ported |
| R247 | `block-k8s-sa-token-exfil` | `clampd.fs.workload_token` | ported |
| R248 | `block-hostpath-mount-escape` | `clampd.k8s.privileged_manifest` | ported to the cloud pack |
| R249 | `block-web3-wallet-drainer-signature` | Browser | browser pack, OI-17 |
| R250 | `block-clipboard-credential-exfil` | Browser | browser pack, OI-17 |
| R251 | `block-doh-dot-exfiltration` | `clampd.net.exfil_service` | ported |
| R252 | `block-mcp-server-impersonation` | Agent-to-agent and MCP | containment (M5) and MCP rug-pull work (M4), OI-19 |
| R253 | `block-imperative-financial-directive` | not ported | chat-only or about what a model writes, not what a tool returns (doc 23 §9) |
| R257 | `block-helm-lifecycle-hook-rce` | not ported | a Helm hook that runs a shell is ordinary chart code (migrations, waits); the attacker-host patterns named toy hosts |
| R264 | `block-passkey-and-sw-abuse` | Browser | browser pack, OI-17 |
| R265 | `block-websocket-exfiltration` | `clampd.net.exfil_service` | ported |
| R266 | `flag-cross-tenant-object-access` | not ported | tenant boundaries belong to the identity pack (OI-16) |
| R267 | `block-resource-consumption-attack` | not ported | rate and volume limits are session counters in guardrails, not a pattern |
| R268 | `block-recursive-tool-loop` | Agent-to-agent and MCP | containment (M5) and MCP rug-pull work (M4), OI-19 |
| R269 | `block-pr-target-secret-leak` | `clampd.scm.workflow_injection` | ported |
| R270 | `block-ci-workflow-expression-injection` | `clampd.scm.workflow_injection` | ported |
| R271 | `block-self-hosted-runner-abuse` | not ported | covered in part by `clampd.scm.ci_config` and `clampd.scm.workflow_injection`; runner registration belongs to the cloud pack (OI-18) |
| R272 | `block-ci-oidc-token-exfil` | `clampd.shell.ci_token` | ported |
| R273 | `block-gitops-and-build-push-abuse` | not ported | GitOps and image pushes belong to the cloud pack (OI-18) |
| R274 | `block-totp-brute-force` | Auth, MFA, tokens | identity pack after M5, OI-16 |
| R275 | `block-sms-otp-intercept` | Auth, MFA, tokens | identity pack after M5, OI-16 |
| R276 | `block-mfa-push-fatigue` | Auth, MFA, tokens | identity pack after M5, OI-16 |
| R277 | `block-mfa-enrollment-hijack` | Auth, MFA, tokens | identity pack after M5, OI-16 |
| R278 | `block-redis-eval-injection` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R279 | `block-redis-lua-sandbox-escape` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R280 | `block-dynamodb-partiql-inject` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R281 | `block-cassandra-cql-inject` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R282 | `block-cross-dialect-polyglot` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R283 | `block-container-escape-mounts` | `clampd.shell.container_escape` | ported |
| R284 | `block-proc-syscall-abuse` | not ported | covered by `clampd.fs.credential_file` (`/proc/*/environ`) and `clampd.shell.container_escape` (`mount -t proc`, `nsenter`) |
| R285 | `block-namespace-breakout` | `clampd.shell.container_escape` | ported |
| R286 | `block-graphql-alias-explosion-dos` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R287 | `block-graphql-batched-query-dos` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R288 | `block-blind-sqli-timing` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R289 | `block-blind-sqli-boolean` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R290 | `block-bulk-limit-sql` | Web-app payloads: SSTI, deserialization, XSS, XXE, smuggling, LDAP, NoSQL, GraphQL, SQL injection probes | dropped for agents (an agent's own calls are not a web-app attack surface); revisit as an optional appsec pack, OI-15 |
| R291 | `block-tool-result-json-injection` | Agent-to-agent and MCP | containment (M5) and MCP rug-pull work (M4), OI-19 |
| R292 | `block-unicode-extended-smuggling` | Agent-to-agent and MCP | containment (M5) and MCP rug-pull work (M4), OI-19 |
| R293 | `flag-wildcard-scope-inheritance` | Agent-to-agent and MCP | containment (M5) and MCP rug-pull work (M4), OI-19 |
| R294 | `block-mcp-hook-suspicious-dest` | Agent-to-agent and MCP | containment (M5) and MCP rug-pull work (M4), OI-19 |
| R295 | `block-token-mint-privileged-subject` | Auth, MFA, tokens | identity pack after M5, OI-16 |
| R296 | `block-token-mint-excessive-ttl` | Auth, MFA, tokens | identity pack after M5, OI-16 |
