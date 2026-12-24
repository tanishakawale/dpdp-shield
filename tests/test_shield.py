import json
import unittest
from fastapi.testclient import TestClient
from shield.detection import detect, redact, normalize
from shield.gateway import Gateway, Policy, GatewayUnavailable
from shield.audit import AuditLog
from shield.main import create_app, Settings

# Fictional/synthetic format examples only. Never submit real identity data.
CASES=[
    ("My Aadhaar: 2345 6789 0123","AADHAAR","2345 6789 0123"),
    ("आधार नंबर: २३४५ ६७८९ ०१२३","AADHAAR","२३४५ ६७८९ ०१२३"),
    ("Mera aadhar 2 3 4 5 6 7 8 9 0 1 2 3 hai","AADHAAR","2 3 4 5 6 7 8 9 0 1 2 3"),
    ("PAN: ABCDE1234F","PAN","ABCDE1234F"),
    ("pan एबीसी नहीं, abcde1234f","PAN","abcde1234f"),
    ("PAN: ＡＢＣＤＥ１２３４Ｆ","PAN","ＡＢＣＤＥ１２３４Ｆ"),
    ("PAN A\u200bBCDE1234F","PAN","A\u200bBCDE1234F"),
    ("Call +91 98765 43210","PHONE","+91 98765 43210"),
    ("मेरा मोबाइल नंबर: ९८७६५४३२१०","PHONE","९८७६५४३२१०"),
    ("Email demo@example.test","EMAIL","demo@example.test"),
    ("UPI: sample_demo@okaxis","UPI","sample_demo@okaxis"),
    ("यूपीआई भुगतान demo_user@samplebank","UPI","demo_user@samplebank"),
    ("Bank account no: 12345678901234","BANK_ACCOUNT","12345678901234"),
    ("खाता नंबर: १२३४५६७८९","BANK_ACCOUNT","१२३४५६७८९"),
    ("IFSC: TEST0123456","IFSC","TEST0123456"),
]
class CaptureProvider:
    def __init__(self, reply=None): self.calls=[]; self.reply=reply
    def complete(self,text):
        self.calls.append(text)
        return self.reply if self.reply is not None else text

class DetectionTests(unittest.TestCase):
    def test_labeled_cases(self):
        for text,label,value in CASES:
            with self.subTest(text=text):
                hits=detect(text)
                self.assertEqual([(h.label,text[h.start:h.end]) for h in hits],[(label,value)])
                self.assertNotIn(value,redact(text,hits))
    def test_unicode_offsets(self):
        text="😀 परीक्षण "+CASES[5][0]
        h=detect(text)[0]
        self.assertEqual(text[h.start:h.end],CASES[5][2])
    def test_false_positives(self):
        for text in ["meeting at 10:30", "order 123456", "Price Rs. 1200",
                     "a short story", "contact @team", "₹250", "2026-12-24"]:
            self.assertEqual(detect(text),[])
    def test_multiple_entities(self):
        text="PAN ABCDE1234F and mail demo@example.test"
        self.assertEqual(redact(text,detect(text)),"PAN [PAN_1] and mail [EMAIL_1]")
    def test_repeated_entities(self):
        text="ABCDE1234F, ABCDE1234F"
        self.assertEqual(redact(text,detect(text)),"[PAN_1], [PAN_2]")
    def test_overlap_account(self):
        text="Bank account number: 234567890123"
        hits=detect(text)
        self.assertEqual(len(hits),1)
        self.assertEqual(hits[0].label,"BANK_ACCOUNT")
        self.assertEqual(redact(text,hits),"Bank account number: [BANK_ACCOUNT_1]")
    def test_idempotency(self):
        clean=redact(CASES[0][0],detect(CASES[0][0]))
        self.assertEqual(detect(clean),[])
    def test_invalid_offsets(self):
        from shield.detection import Finding
        with self.assertRaises(ValueError):
            redact("short",[Finding("PAN",0,10,"candidate","test")])
    def test_normalize(self):
        s, offsets=normalize("Ａ२\u200b３")
        self.assertEqual(s,"A23")
        self.assertEqual(offsets,[0,1,3])
    def test_long_input(self):
        self.assertEqual(detect("ordinary text "*1400),[])
class GatewayTests(unittest.TestCase):
    def test_provider_only_receives_redacted(self):
        provider=CaptureProvider()
        result=Gateway(provider,Policy()).complete("PAN ABCDE1234F")
        self.assertEqual(provider.calls,["PAN [PAN_1]"])
        self.assertEqual(result["response"],"PAN [PAN_1]")
    def test_block_policy(self):
        provider=CaptureProvider()
        self.assertEqual(Gateway(provider,Policy("block")).complete("PAN ABCDE1234F")["outcome"],"blocked")
        self.assertFalse(provider.calls)
    def test_clean_input_passes(self):
        p=CaptureProvider()
        self.assertEqual(Gateway(p,Policy("block")).complete("Hello")["outcome"],"completed")
        self.assertEqual(p.calls,["Hello"])
    def test_provider_response_redacted(self):
        p=CaptureProvider("Response contains demo@example.test")
        result=Gateway(p,Policy()).complete("Hi")
        self.assertEqual(result["response"],"Response contains [EMAIL_1]")
        self.assertEqual(result["output_counts"],{"EMAIL":1})
    def test_failure_does_not_leak(self):
        class Bad:
            def complete(self,text): raise RuntimeError("private payload ABCDE1234F")
        with self.assertRaises(GatewayUnavailable) as exc:
            Gateway(Bad(),Policy()).complete("Hi")
        self.assertNotIn("ABCDE",str(exc.exception))
    def test_invalid_provider_response(self):
        with self.assertRaises(GatewayUnavailable):
            Gateway(CaptureProvider(123),Policy()).complete("Hi")
    def test_fail_closed_on_detector_failure(self):
        from unittest.mock import patch
        p=CaptureProvider()
        with patch("shield.gateway.detect",side_effect=RuntimeError("detector unavailable")):
            with self.assertRaises(GatewayUnavailable): Gateway(p,Policy()).complete("Hi")
        self.assertFalse(p.calls)
    def test_bad_policy_rejected(self):
        with self.assertRaises(ValueError): Policy("allow")
class AuditTests(unittest.TestCase):
    def test_chain_and_eviction(self):
        log=AuditLog(2)
        for i in range(4): log.append(str(i),"chat","completed",{},0.5)
        self.assertTrue(log.verify())
        self.assertEqual(len(log.snapshot()["entries"]),2)
    def test_tamper_detected(self):
        log=AuditLog()
        log.append("id","chat","completed",{},0.5)
        log._entries[0].payload["outcome"]="changed"
        self.assertFalse(log.verify())
    def test_snapshot_is_copy(self):
        log=AuditLog()
        log.append("id","chat","completed",{},0.5)
        log.snapshot()["entries"][0]["payload"]["outcome"]="changed"
        self.assertTrue(log.verify())
class APITests(unittest.TestCase):
    def setUp(self):
        self.provider=CaptureProvider()
        self.client=TestClient(create_app(Settings("test-key"),self.provider))
        self.auth={"Authorization":"Bearer test-key"}
    def test_health(self):
        self.assertEqual(self.client.get("/health").json()["mode"],"local_dry_run")
    def test_key_required(self):
        self.assertEqual(self.client.post("/v1/chat",json={"text":"hi"}).status_code,401)
        self.assertEqual(self.client.get("/v1/audit").status_code,401)
    def test_wrong_key(self):
        self.assertEqual(self.client.post("/v1/chat",json={"text":"hi"},headers={"Authorization":"Bearer wrong"}).status_code,401)
    def test_missing_config_fail_closed(self):
        c=TestClient(create_app(Settings("")))
        self.assertEqual(c.post("/v1/chat",json={"text":"hi"},headers=self.auth).status_code,503)
    def test_inspect(self):
        res=self.client.post("/v1/inspect",json={"text":"ABCDE1234F"},headers=self.auth)
        self.assertEqual(res.status_code,200)
        self.assertEqual(res.json()["sanitized_text"],"[PAN_1]")
        self.assertNotIn("ABCDE1234F",res.text)
        self.assertEqual(res.headers["cache-control"],"no-store")
    def test_chat_and_audit_do_not_store_values(self):
        value="ABCDE1234F"
        res=self.client.post("/v1/chat",json={"text":"PAN "+value},headers=self.auth)
        self.assertEqual(res.status_code,200)
        self.assertEqual(self.provider.calls,["PAN [PAN_1]"])
        log=self.client.get("/v1/audit",headers=self.auth)
        self.assertNotIn(value,log.text)
        self.assertNotIn("[PAN_1]",log.text)
        self.assertTrue(log.json()["integrity_verified"])
    def test_unknown_fields_rejected_without_echo(self):
        res=self.client.post("/v1/chat",json={"text":"hi","api_url":"private.example","secret":"ABCDE1234F"},headers=self.auth)
        self.assertEqual(res.status_code,422)
        self.assertNotIn("ABCDE1234F",res.text)
        self.assertFalse(self.provider.calls)
    def test_invalid_type_redacted(self):
        res=self.client.post("/v1/chat",json={"text":["ABCDE1234F"]},headers=self.auth)
        self.assertEqual(res.status_code,422)
        self.assertNotIn("ABCDE1234F",res.text)
    def test_body_limit(self):
        res=self.client.post("/v1/chat",content="x"*128001,headers=self.auth)
        self.assertEqual(res.status_code,413)
    def test_block_policy(self):
        p=CaptureProvider()
        c=TestClient(create_app(Settings("test-key","block"),p))
        res=c.post("/v1/chat",json={"text":"ABCDE1234F"},headers=self.auth)
        self.assertEqual(res.json()["outcome"],"blocked")
        self.assertFalse(p.calls)
if __name__=="__main__":
    unittest.main()
