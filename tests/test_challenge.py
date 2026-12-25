"""Tests of the evaluation machinery, not a claim that every case is detected."""
import json
import unittest
from benchmarks.challenge_corpus import cases, fingerprint, LABELS
from benchmarks.challenge_evaluate import Tally, nearest_rank, evaluate, metrics
from benchmarks.challenge_corpus import render
from shield.detection import detect
from shield.gateway import Gateway, Policy, GatewayUnavailable

class ChallengeTests(unittest.TestCase):
    def test_frozen_corpus(self):
        rows=cases()
        self.assertEqual(len(rows),396)
        self.assertEqual(len({r.id for r in rows}),396)
        self.assertEqual(len({r.text for r in rows}),396)
        self.assertEqual(sum(len(r.gold) for r in rows),432)
        self.assertEqual({l for r in rows for l,_,_ in r.gold},set(LABELS))
        self.assertEqual(fingerprint(rows),fingerprint(cases()))
        self.assertEqual(fingerprint(rows),"02de59ad9b21299d9f0db98dc62f7c6410ab84684431baafe031c2ce14b38476")
        for r in rows:
            last=0
            for _,a,b in r.gold:
                self.assertTrue(last<=a<b<=len(r.text))
                last=b
    def test_repeated_values_have_distinct_gold_positions(self):
        row=render("repeat","en","multi_entity",(("EMAIL","a@b.test")," and ",("EMAIL","a@b.test")))
        self.assertEqual(row.gold,(("EMAIL",0,8),("EMAIL",13,21)))
    def test_wrong_label_can_still_cover_gold(self):
        t=Tally();t.add({("PAN",1,4)},{("PHONE",1,4)},6)
        r=t.result()
        self.assertEqual(r["exact"],metrics(0,1,1))
        self.assertEqual(r["full_span_coverage"],1)
    def test_partial_mask_counts_as_leak(self):
        t=Tally();t.add({("EMAIL",1,5)},{("EMAIL",1,3)},10)
        r=t.result()
        self.assertEqual(r["not_fully_masked_spans"],1)
        self.assertEqual(r["unmasked_gold_codepoints"],2)
        self.assertEqual(r["message_leak_rate"],1)
    def test_overmask_and_negative_false_positive(self):
        t=Tally();t.add(set(),{("PAN",1,3)},4)
        r=t.result()
        self.assertEqual(r["negative_false_positive_rate"],1)
        self.assertEqual(r["overmask_rate"],.5)
        self.assertIsNone(r["message_leak_rate"])
    def test_nearest_rank(self):
        self.assertEqual(nearest_rank([1,2,3,4,5],.95),5)
        self.assertEqual(nearest_rank([2,1,3],.5),2)
        self.assertIsNone(nearest_rank([],.95))
    def test_actual_gateway_misses_are_reported_both_modes(self):
        row=render("miss","en","fixture",("Name: ",("PERSON","Invented Example")))
        report=evaluate(lambda s:[],[row],1)
        for mode in ("redact","block"):
            self.assertEqual(report["gateway_mock"][mode]["provider_called_with_uncovered_gold"],1)
        self.assertNotIn("Invented Example",json.dumps(report))
    def test_gateway_masks_real_rule_hit_and_block_prevents_transport(self):
        row=render("hit","en","fixture",("Email: ",("EMAIL","fictional@example.test")))
        report=evaluate(detect,[row],1)
        self.assertEqual(report["gateway_mock"]["redact"]["provider_called"],1)
        self.assertEqual(report["gateway_mock"]["redact"]["provider_called_with_uncovered_gold"],0)
        self.assertEqual(report["gateway_mock"]["block"]["provider_called"],0)
        self.assertEqual(report["gateway_mock"]["block"]["blocked"],1)
    def test_provider_output_is_screened(self):
        class Provider:
            def complete(self,text):return "reply to output@example.test"
        result=Gateway(Provider(),Policy("redact"),detect).complete("Plain request")
        self.assertEqual(result["output_counts"],{"EMAIL":1})
        self.assertNotIn("output@example.test",result["response"])
    def test_provider_failure_does_not_echo_payload(self):
        class Provider:
            def complete(self,text):raise RuntimeError("fictional@example.test")
        with self.assertRaises(GatewayUnavailable) as error:
            Gateway(Provider(),Policy("redact"),detect).complete("Plain request")
        self.assertNotIn("fictional@example.test",str(error.exception))
