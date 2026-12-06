# Regression manifests

Repository-level evaluation sets used by recipe promotion (`pyspector.evolve.regressions`).
This directory lives at the repository root and is **not packaged** with the scanner.

* `<name>.json` - the **public manifest**: schema-validated cases (positive and negative) described
  only by vocabulary tokens (vulnerability class, framework, entry/flow shape, expected outcome), a
  pseudonymous repository token, the train/holdout partition and `derived_from` (which repository
  tokens each recipe was derived from). It never contains repository names, revisions, paths,
  routes, payloads or findings.
* `<name>.private.json` - **private provenance** (case id -> repository, revision, finding id).
  Written with mode 0600; must be git-ignored (`corpus/regressions/*.private.json`); never committed and never read by the public tooling
  except to rebuild a manifest.

Rules

1. The partition is a stable hash of the *repository* (`governance.repository_partition`), never of
   a finding, so every case of one repository is on the same side of the split.
2. A repository used to derive a recipe never measures that recipe: `check_leakage` fails the
   manifest when a recipe is evaluated on a case of one of its `derived_from` repositories.
3. Negative cases (false positives, near misses, safe fixtures) are as important as positive ones:
   a recipe that matches and "succeeds" on a negative case is quarantined.
