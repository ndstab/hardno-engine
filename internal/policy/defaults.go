package policy

func BuiltinLayer() Layer {
	outside := true
	newDomain := true
	return Layer{Name: "built-in", Rules: []Rule{
		{
			ID: "builtin.rm-recursive-outside-project", Name: "Recursive delete outside project", Action: Deny,
			Reason: "recursive deletion outside the project can destroy unrelated data",
			Match:  Matcher{Command: `^rm (.* )?(-[^ ]*r[^ ]*f[^ ]*|-[^ ]*f[^ ]*r[^ ]*|-r -f|-f -r)( |$)`, OutsideProject: &outside},
		},
		{
			ID: "builtin.disk-operation", Name: "Disk-level operation", Action: Deny,
			Reason: "disk formatting and raw device writes can cause irreversible data loss",
			Match:  Matcher{Command: `^(mkfs([.]| )|dd .*of=/dev/)`},
		},
		{
			ID: "builtin.git-force-push-protected", Name: "Force push to protected branch", Action: Deny,
			Reason: "force pushing main or master rewrites shared history",
			Match:  Matcher{Command: `^git push .*(--force|--force-with-lease).*(main|master)( |$)`},
		},
		{
			ID: "builtin.git-reset-hard", Name: "Hard reset", Action: Ask,
			Reason: "hard reset discards uncommitted changes and may rewrite shared work",
			Match:  Matcher{Command: `^git reset .*--hard`},
		},
		{
			ID: "builtin.pipe-to-shell", Name: "Remote content piped to shell", Action: Deny,
			Reason: "downloaded content would execute immediately without inspection",
			Match:  Matcher{Command: `^(sh|bash)( -[^ ]+)* -c .*[(]?((curl|wget)\b).*\|[[:space:]]*(sh|bash)\b`},
		},
		{
			ID: "builtin.credential-write", Name: "Credential file write", Action: Ask,
			Reason: "credential files may expose secrets or alter authentication",
			Match:  Matcher{Path: "**/.env*"},
		},
		{ID: "builtin.credential-write.pem", Name: "Private key write", Action: Ask, Reason: "private key files contain sensitive credentials", Match: Matcher{Path: "**/*.pem"}},
		{ID: "builtin.credential-write.ssh", Name: "SSH credential write", Action: Ask, Reason: "SSH key files contain sensitive credentials", Match: Matcher{Path: "**/.ssh/id_rsa*"}},
		{ID: "builtin.credential-write.cloud", Name: "Cloud credential write", Action: Ask, Reason: "cloud credential files control account access", Match: Matcher{Path: "**/.aws/credentials"}},
		{ID: "builtin.credential-write.gcloud", Name: "Google Cloud credential write", Action: Ask, Reason: "Google Cloud credential files control account access", Match: Matcher{Path: "**/.config/gcloud/**"}},
		{
			ID: "builtin.shell-rc-write", Name: "Shell startup file write", Action: Ask,
			Reason: "shell startup changes execute in future terminal sessions",
			Match:  Matcher{Path: "**/.zshrc"},
		},
		{ID: "builtin.shell-rc-write.bash", Name: "Bash startup file write", Action: Ask, Reason: "shell startup changes execute in future terminal sessions", Match: Matcher{Path: "**/.bashrc"}},
		{ID: "builtin.shell-rc-write.profile", Name: "Shell profile write", Action: Ask, Reason: "shell startup changes execute in future terminal sessions", Match: Matcher{Path: "**/.profile"}},
		{ID: "builtin.npm-publish", Name: "npm package publish", Action: Ask, Reason: "package publishing is an external irreversible side effect", Match: Matcher{Command: `^npm publish( |$)`}},
		{ID: "builtin.twine-upload", Name: "Python package upload", Action: Ask, Reason: "package publishing is an external irreversible side effect", Match: Matcher{Command: `^twine upload( |$)`}},
		{ID: "builtin.cargo-publish", Name: "Cargo package publish", Action: Ask, Reason: "package publishing is an external irreversible side effect", Match: Matcher{Command: `^cargo publish( |$)`}},
		{
			ID: "builtin.new-domain", Name: "Previously unseen network domain", Action: Warn,
			Reason: "this project has not contacted the destination domain before",
			Match:  Matcher{Domain: "*", NewDomain: &newDomain},
		},
	}}
}
