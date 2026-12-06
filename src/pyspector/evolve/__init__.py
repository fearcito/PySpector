"""Recipe evolution: schema-v2 corpora (detection, exploit, fix), canonical ids, privacy lint,
calculated maturity and promotion gates, outcome statistics, applicability matching.

Submodules (import what you need; nothing here executes recipe data):

* :mod:`~pyspector.evolve.operator_ids` - closed vocabularies and operator allowlists;
* :mod:`~pyspector.evolve.canonical`    - content-derived ids;
* :mod:`~pyspector.evolve.schema`       - validation (hand-written + JSON Schema);
* :mod:`~pyspector.evolve.privacy`      - privacy lint;
* :mod:`~pyspector.evolve.stats`        - outcome events and aggregation;
* :mod:`~pyspector.evolve.governance`   - calculated maturity, promotion decisions, quarantine;
* :mod:`~pyspector.evolve.matching`     - staged applicability matching;
* :mod:`~pyspector.evolve.corpus`       - corpus loading, :class:`RecipeBook`, detection fragments.
"""
