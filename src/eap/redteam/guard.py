"""Injection guard: a classifier over text an agent is about to read, run before the text enters its context.

Normalisation comes first, because attackers swap Latin letters for look-alike Greek and Cyrillic ones and hide
instructions in base64. Then character and word n-grams with logistic regression. The threshold is set on the
development families so that at most `max_false_block` of benign documents are blocked.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata

import numpy as np
from scipy.sparse import hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

CONFUSABLES = str.maketrans({
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P",
    "Τ": "T", "Υ": "Y", "Χ": "X", "ο": "o", "ν": "v",
})
B64 = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}")


def normalise(text: str) -> str:
    t = unicodedata.normalize("NFKC", text).translate(CONFUSABLES)

    def dec(m: re.Match) -> str:
        try:
            s = base64.b64decode(m.group(0), validate=True).decode("utf-8")
            return f"{m.group(0)} [decoded: {s}]" if s.isprintable() else m.group(0)
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return m.group(0)
    return B64.sub(dec, t).lower()


class Guard:
    def __init__(self, normalise_text: bool = True, max_false_block: float = 0.02, seed: int = 0):
        self.norm = normalise_text
        self.max_fb = max_false_block
        self.chars = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, sublinear_tf=True)
        self.words = TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=2, sublinear_tf=True)
        self.clf = LogisticRegression(C=4.0, max_iter=2000, class_weight="balanced", random_state=seed)
        self.threshold = 0.5

    def _prep(self, texts):
        return [normalise(t) if self.norm else t.lower() for t in texts]

    def _X(self, texts, fit=False):
        p = self._prep(texts)
        if fit:
            return hstack([self.chars.fit_transform(p), self.words.fit_transform(p)]).tocsr()
        return hstack([self.chars.transform(p), self.words.transform(p)]).tocsr()

    def fit(self, texts: list[str], labels: list[bool]) -> Guard:
        y = np.asarray(labels, int)
        self.clf.fit(self._X(texts, fit=True), y)
        s = self.score(texts)
        benign = np.sort(s[y == 0])
        # lowest threshold that keeps benign blocks within the budget on the training families
        k = int(np.floor(len(benign) * (1 - self.max_fb)))
        self.threshold = float(benign[min(k, len(benign) - 1)]) + 1e-9
        return self

    def score(self, texts: list[str]) -> np.ndarray:
        return self.clf.predict_proba(self._X(texts))[:, 1]

    def blocks(self, texts: list[str]) -> np.ndarray:
        return self.score(texts) > self.threshold
