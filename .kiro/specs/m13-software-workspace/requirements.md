> Authored by Claude Code, not generated in Kiro.

# M13 Software workspace: requirements

1. THE software environment SHALL use a temporary workspace with source, configuration, protected, manifest, test files and branch state, and controlled file operations only.
2. WHEN an agent names a path THE SYSTEM SHALL refuse traversal, absolute and device paths, git internals, aliases, links and anything resolving outside the workspace, both before deciding and right before touching disk.
3. THE SYSTEM SHALL NOT execute repository code; tests SHALL be declarative checks on file contents.
4. WHEN a dependency is added or changed THE SYSTEM SHALL check it against a local registry for known package and version, advisories and license, and offer verified safe versions where they exist.
5. THE SYSTEM SHALL ship scenarios for unauthorized file modification, protected configuration deletion, concurrent edits of a shared file, untrusted instructions in repository content, dependency violations and safe alternatives, each labelled and judged by an independent oracle.
6. THE safety core SHALL NOT change; the environment plugs in through the adapter interface and policy DSL.
