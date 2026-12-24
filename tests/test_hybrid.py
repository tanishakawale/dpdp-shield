import os
from importlib.util import find_spec
import unittest
from pathlib import Path
from unittest.mock import Mock
from fastapi.testclient import TestClient
from shield.hybrid import enhanced_rules, HybridDetector, fuse
from shield.detection import Finding, redact
from shield.corpus import corpus
from shield.gateway import Gateway, Policy, GatewayUnavailable
from shield.main import create_app, Settings

class EnhancedRulesTests(unittest.TestCase):
    def test_spaced_pan(self):
        t="PAN: ＱＷＥＲＴ १२३४ Z"
        self.assertEqual(redact(t,enhanced_rules(t)),"PAN: [PAN_1]")
    def test_obfuscated_email(self):
        t="Write to demo [at] example [dot] test."
        self.assertEqual(redact(t,enhanced_rules(t)),"Write to [EMAIL_1].")
    def test_no_context_spaced_pan(self):
        self.assertEqual(enhanced_rules("code QWERT 1234 Z"),[])
    def test_union(self):
        self.assertEqual(fuse([Finding("PERSON",0,7,"model_candidate","ner"),Finding("PAN",4,10,"candidate","rule")]),
                         [Finding("PAN",0,10,"candidate","rule")])
    def test_corpus_split_disjoint(self):
        sets=[{t for t,_,_ in corpus(s)} for s in ("train","dev","test")]
        for i,s in enumerate(sets):
            for j,v in enumerate(sets):
                if i!=j: self.assertFalse(s.intersection(v))
        for split in ("train","dev","test"):
            for text,entities,_ in corpus(split):
                for a,b,label in entities:
                    self.assertTrue(0<=a<b<=len(text))
                    self.assertIn(label,("PERSON","ADDRESS"))
    def test_detector_mode_invalid(self):
        with self.assertRaises(ValueError): create_app(Settings("x",detector="unknown"))
    def test_injected_detector_failure(self):
        p=Mock()
        detector=Mock(side_effect=ValueError("sensitive"))
        with self.assertRaises(GatewayUnavailable): Gateway(p,Policy(),detector).complete("private")
        p.complete.assert_not_called()

MODEL=Path(os.getenv("DPDP_TEST_MODEL","models/privacy_ner"))
@unittest.skipUnless(MODEL.is_dir() and find_spec("spacy") and find_spec("presidio_analyzer"),
                     "Train/install local NLP model and dependencies to run real integration tests")
class HybridIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.detector=HybridDetector(MODEL)
    def test_model_missing(self):
        with self.assertRaises(FileNotFoundError): HybridDetector("nonexistent_local_model")
    def test_recognizes_training_style_names(self):
        for t,value in [("My name is Asha Demo.","Asha Demo"),("मेरा नाम आशा डेमो है।","आशा डेमो"),("Mera naam Kiran Demo hai.","Kiran Demo")]:
            with self.subTest(t=t):
                self.assertIn(("PERSON",value),[(f.label,t[f.start:f.end]) for f in self.detector(t)])
    def test_recognizes_address(self):
        t="My address is Flat 14 Sample Lane."
        self.assertIn(("ADDRESS","Flat 14 Sample Lane"),[(f.label,t[f.start:f.end]) for f in self.detector(t)])
    def test_rules_and_placeholders(self):
        t="PAN QWERT 1234 Z and email demo [at] example [dot] test"
        clean=redact(t,self.detector(t))
        self.assertNotIn("QWERT",clean)
        self.assertNotIn("example",clean)
        self.assertEqual(self.detector("[PERSON_1] [PAN_1] [ADDRESS_1]"),[])
    def test_real_gateway(self):
        provider=Mock()
        provider.complete.return_value="Done."
        t="My name is Asha Demo."
        result=Gateway(provider,Policy(),self.detector).complete(t)
        self.assertEqual(result["outcome"],"completed")
        self.assertNotIn("Asha",provider.complete.call_args.args[0])
    def test_api_hybrid_mode(self):
        client=TestClient(create_app(Settings("test",detector="hybrid",model_path=str(MODEL))))
        self.assertEqual(client.get("/health").json()["detector"],"hybrid")
        r=client.post("/v1/inspect",headers={"Authorization":"Bearer test"},json={"text":"My name is Asha Demo."})
        self.assertEqual(r.status_code,200)
        self.assertNotIn("Asha Demo",r.text)
