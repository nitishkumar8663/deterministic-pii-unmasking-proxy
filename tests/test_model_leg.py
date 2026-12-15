"""Tests for the model leg parsing and span merging (no network)."""
import unittest

from pii_proxy.model_leg import merge_spans, parse_model_spans
from pii_proxy.patterns import Span


class TestParseModelSpans(unittest.TestCase):
    def test_valid_json_list(self):
        text = "Meera Patel called about the order."
        raw = '[{"start": 0, "end": 11, "type": "PERSON"}]'
        spans = parse_model_spans(text, raw)
        self.assertEqual(len(spans), 1)
        self.assertEqual((spans[0].start, spans[0].end), (0, 11))
        self.assertEqual(spans[0].entity, "PERSON")
        self.assertEqual(spans[0].pattern_id, "MODEL")

    def test_text_anchored_item(self):
        text = "Meera Patel called about the order."
        raw = '[{"text": "Meera Patel", "type": "PERSON"}]'
        spans = parse_model_spans(text, raw)
        self.assertEqual(len(spans), 1)
        self.assertEqual((spans[0].start, spans[0].end), (0, 11))
        self.assertEqual(spans[0].entity, "PERSON")

    def test_text_item_must_occur_verbatim(self):
        text = "Meera Patel called about the order."
        raw = '[{"text": "Meera Patil", "type": "PERSON"}]'
        self.assertEqual(parse_model_spans(text, raw), [])

    def test_duplicate_values_resolve_to_distinct_spans(self):
        text = "Divya Khan and Aarav Sharma are joint holders."
        raw = ('[{"text": "Divya Khan", "type": "PERSON"},'
               ' {"text": "Aarav Sharma", "type": "PERSON"},'
               ' {"text": "Divya Khan", "type": "PERSON"}]')
        spans = parse_model_spans(text, raw)
        # The second "Divya Khan" has no fresh occurrence, so it drops.
        self.assertEqual(len(spans), 2)
        self.assertEqual((spans[0].start, spans[0].end), (0, 10))
        self.assertEqual((spans[1].start, spans[1].end), (15, 27))

    def test_garbage_returns_nothing(self):
        text = "Hello world."
        self.assertEqual(parse_model_spans(text, "no json here"), [])
        self.assertEqual(parse_model_spans(text, "not a list"), [])
        self.assertEqual(parse_model_spans(text, ""), [])

    def test_out_of_range_dropped(self):
        text = "Short."
        raw = ('[{"start": 0, "end": 99, "type": "PERSON"},'
               ' {"start": -1, "end": 2, "type": "PERSON"},'
               ' {"start": 3, "end": 3, "type": "PERSON"}]')
        self.assertEqual(parse_model_spans(text, raw), [])

    def test_unknown_type_dropped(self):
        text = "Meera Patel called."
        raw = '[{"start": 0, "end": 11, "type": "ALIEN"}]'
        self.assertEqual(parse_model_spans(text, raw), [])

    def test_json_embedded_in_prose(self):
        text = "Meera Patel called about the order."
        raw = ('Here are the spans:\n'
               '[{"start": 0, "end": 11, "type": "PERSON"}]\nDone.')
        spans = parse_model_spans(text, raw)
        self.assertEqual(len(spans), 1)

    def test_ssn_type_accepted(self):
        text = "My SSN is 123-45-6789."
        raw = '[{"start": 10, "end": 21, "type": "SSN"}]'
        spans = parse_model_spans(text, raw)
        self.assertEqual(len(spans), 1)
        self.assertEqual(spans[0].entity, "SSN")


class TestMergeSpans(unittest.TestCase):
    def test_rules_win_on_overlap(self):
        rules = [Span(0, 11, "PERSON", "P12")]
        model = [Span(0, 11, "PERSON", "MODEL"),
                 Span(20, 31, "PERSON", "MODEL")]
        merged = merge_spans(rules, model)
        self.assertEqual(len(merged), 2)
        self.assertEqual(merged[0].pattern_id, "P12")
        self.assertEqual(merged[1].pattern_id, "MODEL")

    def test_model_only_adds(self):
        rules = [Span(0, 5, "EMAIL", "P01")]
        model = [Span(10, 20, "PERSON", "MODEL")]
        merged = merge_spans(rules, model)
        self.assertEqual(len(merged), 2)


if __name__ == "__main__":
    unittest.main()
