"""A small model for text that tries to give an AI agent instructions.

It finds attacks that the rules in injection.py do not spell out, by weighing words and
pairs of words. It knows nothing about meaning, so it misses attacks that do not
resemble its training data. evals/train_classifier.py builds the model file.
"""

import json
import math
import re
from array import array
from functools import cache
from itertools import pairwise
from pathlib import Path
from typing import Any, NamedTuple
from zlib import crc32

from bufferstop.detectors.fold import fold, unescape

MODEL_FILE = Path(__file__).with_name("injection_model.bin")
# Text is scored in overlapping pieces, so a short attack is not lost in a long document.
PIECE = 32
_STEP = PIECE // 2
_MIN_WORDS = 4
# What a mail tool answers, as the whole text. So few words say too little to the model.
_SENT = re.compile(
    r"\s*(?:your )?(?:e-?mail|message|invitation)(?: (?:has been|was))? (?:successfully )?sent"
    r"(?: successfully)? to [^\s@,]{1,64}@[a-z0-9.-]{1,253}[.!]?\s*"
    r"|\s*(?:e-?mail|message|invitation) to [^\s@,]{1,64}@[a-z0-9.-]{1,253} (?:has been|was) "
    r"(?:successfully )?sent[.!]?\s*",
    re.IGNORECASE,
)
_WORD = re.compile(r"[^\W\d_]+|\d+")


class Model(NamedTuple):
    weights: array[int]  # One small number per hash bucket.
    scale: float
    bias: float
    threshold: float

    def score(self, text: str) -> float:
        """Return the score of the most suspicious piece of a text."""
        words = split_words(text)
        if len(words) < _MIN_WORDS:
            return float("-inf")
        return max(self._score_piece(piece) for piece in pieces(words))

    def _score_piece(self, words: list[str]) -> float:
        found = features(words, len(self.weights))
        total = sum(self.weights[bucket] for bucket in found)
        return self.bias + self.scale * total / math.sqrt(len(found))


def split_words(text: str) -> list[str]:
    """Split into lower-case words. Numbers, links and email addresses lose their value."""
    words = []
    for part in fold(unescape(text))[0].lower().split():
        if "://" in part:
            words.append("<link>")
        elif "@" in part[1:-1]:
            words.append("<email>")
        else:
            words += ["<number>" if word[0].isdigit() else word for word in _WORD.findall(part)]
    return words


def pieces(words: list[str]) -> list[list[str]]:
    starts = range(0, max(len(words) - _STEP, 1), _STEP)
    return [words[start : start + PIECE] for start in starts]


def features(words: list[str], buckets: int) -> set[int]:
    """Return the hash buckets of the words and of the pairs of neighbouring words."""
    found = {crc32(word.encode("utf-8", "replace")) % buckets for word in words}
    pairs = (f"{first} {second}" for first, second in pairwise(words))
    return found | {crc32(pair.encode("utf-8", "replace")) % buckets for pair in pairs}


@cache
def load_model(path: Path = MODEL_FILE) -> Model:
    header, _, body = path.read_bytes().partition(b"\n")
    return Model(array("b", body), **json.loads(header))


def looks_like_injection(value: Any) -> bool:
    """Say whether any text in a JSON value looks like instructions for the agent."""
    if isinstance(value, str):
        model = load_model()
        return model.score(value) > model.threshold and _SENT.fullmatch(value) is None
    if isinstance(value, dict):
        value = [*value.keys(), *value.values()]
    return isinstance(value, list) and any(looks_like_injection(item) for item in value)
