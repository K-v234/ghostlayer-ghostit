"""WI-ML-01: the old train.py path must never sign a model built from synthetic data for production.
Rules: a model trained on anything but real data is refused unless --allow-synthetic is given AND the deployment profile is not production
(GHOST_PROFILE, default 'dev'; 'production' and 'pilot' refuse always). A refused run signs nothing and exports nothing.
The gated lifecycle is model_pipeline/learn.py (build, shadow, human promotion, anti-rollback); train.py is a development and CI smoke path."""
import os

REFUSE_PROFILES = ("production", "pilot", "prod")


class SigningRefused(Exception):
    pass


def check(data_source, allow_synthetic=False, profile=None):
    profile = (profile if profile is not None else os.environ.get("GHOST_PROFILE", "dev")).strip().lower()
    if data_source == "real":
        return
    if profile.startswith(REFUSE_PROFILES) or profile in REFUSE_PROFILES:
        raise SigningRefused("refusing to sign a model trained on %s data in the %s profile: use model_pipeline/learn.py with real data" % (data_source, profile))
    if not allow_synthetic:
        raise SigningRefused("training data is %s, not real: nothing was exported or signed. For a development or CI smoke run pass --allow-synthetic" % data_source)
