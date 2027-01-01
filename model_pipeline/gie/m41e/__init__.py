"""M4.1e.2: offline observability-aware feature view. A MEASUREMENT tool, not a scorer.

For each of the locked 17 features and for each platform separately it states whether the number the live extractor produces can mean what its name says, using only
the events that platform's agent really sent. It never changes the 17-feature vector (the vector is computed by the live `features.py`, loaded from its file and fed the
same events), never changes a score, threshold, model or baseline, and nothing in the live path imports it. Linux and Windows are never pooled."""
