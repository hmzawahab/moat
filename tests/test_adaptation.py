from datetime import UTC, datetime, timedelta

import jwt
import numpy as np
import pytest

from pipeline.adaptation import AdaptationCorpus, evaluate_candidate
from pipeline.analyst_auth import mint_analyst, verify_analyst
from pipeline.detector import FEATURE_NAMES


def test_analyst_assertions_require_role_and_expire():
    secret = b"test-assertion-secret-for-moat-analysts"
    subject = "ada"
    token = mint_analyst(secret, subject)
    assert verify_analyst(secret, token, {subject}) == subject
    with pytest.raises(jwt.InvalidTokenError):
        verify_analyst(secret, token, {"reader"})
    expired = mint_analyst(secret, subject, now=datetime.now(UTC) - timedelta(minutes=3))
    with pytest.raises(jwt.ExpiredSignatureError):
        verify_analyst(secret, expired, {subject})


def test_retraining_waits_for_both_classes_and_uses_only_train_and_approved_feedback(monkeypatch):
    def features(values):
        return np.array([[value] * len(FEATURE_NAMES) for value in values])

    class Scores:
        def __init__(self, values):
            self.values = values
            self.fit_inputs = None

        def fit(self, x, y):
            self.fit_inputs = x, y

        def predict_proba(self, x):
            positives = np.array([self.values[row[0]] for row in x])
            return np.column_stack((1 - positives, positives))

    corpus = AdaptationCorpus(features([10, 20]), np.array([False, True]),
                              features([30, 40]), np.array([False, True]), frozenset(), 1.0, 0.0)
    active = Scores({30: 0.2, 40: 0.8, 50: 0.9, 60: 0.1})
    refit = Scores({30: 0.2, 40: 0.8, 50: 0.1, 60: 0.9})
    monkeypatch.setattr("pipeline.adaptation.make_forest", lambda: refit)
    reviews = [
        {"features": dict.fromkeys(FEATURE_NAMES, 50), "verdict": "false_alarm"},
        {"features": dict.fromkeys(FEATURE_NAMES, 60), "verdict": "confirmed"},
    ]
    failed, model = evaluate_candidate(corpus, active, 0.5, reviews, 2)
    assert not failed["promotable"] and model is None and refit.fit_inputs is None
    result, model = evaluate_candidate(corpus, active, 0.5, reviews, 1)
    assert result["promotable"] and result["method"] == "retrain" and model is refit
    assert np.array_equal(refit.fit_inputs[0], features([10, 20, 50, 60]))
    assert np.array_equal(refit.fit_inputs[1], [False, True, False, True])
