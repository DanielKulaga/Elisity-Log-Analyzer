"""Detector registry.

Rules in YAML reference a detector by ``type``. Three generic primitives cover
every behaviour in the assessment (and most of what a junior SOC writes in
Sigma) without a single hard-coded attack in Python:

* ``threshold`` - N events / N distinct values per key in a sliding window
* ``signature`` - single-event match, optionally regex patterns on a field
* ``sequence``  - failures followed by success (compromise)

New behaviour => new rule in YAML. New *kind* of logic => new class + one line here.
"""

from __future__ import annotations

from log_analyzer.detectors.base import (
    BoundedStateStore,
    Detector,
    DetectorConfigError,
    DetectorSettings,
)
from log_analyzer.detectors.sequence import SequenceDetector
from log_analyzer.detectors.signature import SignatureDetector
from log_analyzer.detectors.threshold import ThresholdDetector

DETECTOR_TYPES: dict[str, type[Detector]] = {
    cls.type_name: cls for cls in (ThresholdDetector, SignatureDetector, SequenceDetector)
}

__all__ = [
    "DETECTOR_TYPES",
    "BoundedStateStore",
    "Detector",
    "DetectorConfigError",
    "DetectorSettings",
    "SequenceDetector",
    "SignatureDetector",
    "ThresholdDetector",
]
