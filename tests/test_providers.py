import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock
import hashlib
import httpx
from fastapi.testclient import TestClient
from shield.gateway import Gateway,LocalEchoProvider,Policy,GatewayUnavailable
from shield.providers import TextAdapter,ProviderConfig,ProviderDemo,DemoUnavailable,DemoBudgetExceeded
from shield.main import Settings,create_app
from shield.rotate_demo_key import rotate

def openai_response():
    return {"status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"Updated."}]}],
            "usage":{"input_tokens":17,"output_tokens":4,"total_tokens":21}}
def gemini_response():
    return {"candidates":[{"finishReason":"STOP","content":{"parts":[{"text":"Hidden","thought":True},{"text":"Updated."}]}}],
            "usageMetadata":{"promptTokenCount":12,"candidatesTokenCount":3,"thoughtsTokenCount":2,"totalTokenCount":17}}

class ProviderTests(unittest.TestCase):
    def test_openai_contract(self):
        def handler(r):
            self.assertEqual(str(r.url),"https://api.openai.com/v1/responses")
            self.assertEqual(r.headers["Authorization"],"Bearer mock")
            data=json.loads(r.content)
            self.assertEqual(data["input"],"[PAN_1]")
            self.assertFalse(data["store"])
            self.assertEqual(data["max_output_tokens"],256)
            self.assertNotIn("tools",data)
            return httpx.Response(200,json=openai_response())
        a=TextAdapter(ProviderConfig("openai","model-1","mock"),httpx.MockTransport(handler))
        self.assertEqual(a.complete("[PAN_1]"),"Updated.")
        self.assertEqual(a.usage["total_tokens"],21)
    def test_gemini_contract(self):
        def handler(r):
            self.assertEqual(str(r.url),"https://generativelanguage.googleapis.com/v1beta/models/model-1:generateContent")
            self.assertEqual(r.headers["x-goog-api-key"],"mock")
            data=json.loads(r.content)
            self.assertEqual(data["contents"][0]["parts"][0]["text"],"[PAN_1]")
            self.assertNotIn("tools",data)
            return httpx.Response(200,json=gemini_response())
        a=TextAdapter(ProviderConfig("gemini","model-1","mock"),httpx.MockTransport(handler))
        self.assertEqual(a.complete("[PAN_1]"),"Updated.")
        self.assertEqual(a.usage["output_tokens"],5)
    def test_error_does_not_echo_or_follow_redirect(self):
        for status in (302,401,429,500):
            calls=[]
            def handler(r):
                calls.append(r)
                return httpx.Response(status,text="secret mock",headers={"Location":"https://untrusted.example/"})
            a=TextAdapter(ProviderConfig("openai","model","mock"),httpx.MockTransport(handler))
            with self.assertRaises(DemoUnavailable) as cm:a.complete("synthetic")
            self.assertNotIn("secret",str(cm.exception))
            self.assertEqual(len(calls),1)
    def test_invalid_model(self):
        with self.assertRaises(ValueError):ProviderConfig("gemini","../../secret","mock")
    def test_incomplete_output(self):
        a=TextAdapter(ProviderConfig("openai","model","mock"),httpx.MockTransport(lambda r:httpx.Response(200,json={"status":"incomplete"})))
        with self.assertRaises(DemoUnavailable):a.complete("test")
    def demo(self,handler,policy="redact",budget=3,detector=None):
        return ProviderDemo({"openai":ProviderConfig("openai","model","mock")},Gateway(LocalEchoProvider(),Policy(policy),detector),budget,httpx.MockTransport(handler))
    def test_fixture_only_and_output_mask(self):
        sent=[]
        def handler(r):
            sent.append(json.loads(r.content)["input"])
            response=openai_response()
            response["output"][0]["content"][0]["text"]="Email person@example.test"
            return httpx.Response(200,json=response)
        d=self.demo(handler)
        callback=Mock()
        result=d.run("openai","english_email",before_send=callback)
        self.assertEqual(sent,["Email [EMAIL_1]"])
        self.assertEqual(result["response"],"Email [EMAIL_1]")
        callback.assert_called_once()
        with self.assertRaises(DemoUnavailable):d.run("openai","arbitrary private text",before_send=callback)
        self.assertEqual(len(sent),1)
    def test_coverage_failure(self):
        cb=Mock()
        d=self.demo(lambda r:self.fail("network invoked"),detector=lambda _:[])
        with self.assertRaises(DemoUnavailable):d.run("openai","english_email",before_send=cb)
        cb.assert_not_called()
    def test_budget_and_no_retry(self):
        handler=Mock(return_value=httpx.Response(429))
        d=self.demo(handler,budget=1)
        with self.assertRaises(GatewayUnavailable):d.run("openai","english_email",before_send=lambda:None)
        with self.assertRaises(DemoBudgetExceeded):d.run("openai","english_email",before_send=lambda:None)
        handler.assert_called_once()
    def test_failed_audit_prevents_call(self):
        d=self.demo(lambda r:self.fail("network called"))
        with self.assertRaises(RuntimeError):d.run("openai","english_email",before_send=Mock(side_effect=RuntimeError("audit failed")))
    def test_block_policy(self):
        d=self.demo(lambda r:self.fail("network called"),policy="block")
        self.assertEqual(d.run("openai","english_email",before_send=lambda:None)["outcome"],"blocked")
    def test_default_disabled_and_no_arbitrary_prompt(self):
        c=TestClient(create_app(Settings("test-key")))
        auth={"Authorization":"Bearer test-key"}
        body={"provider":"openai","fixture":"english_email","confirm_external":True}
        self.assertEqual(c.get("/v1/providers",headers=auth).json()["enabled"],False)
        self.assertEqual(c.post("/v1/provider/demo",headers=auth,json=body).status_code,503)
        self.assertEqual(c.post("/v1/provider/demo",headers=auth,json={**body,"text":"private"}).status_code,422)
        self.assertEqual(c.post("/v1/provider/demo",headers=auth,json={**body,"confirm_external":False}).status_code,422)
        self.assertIn("Local dry-run",c.post("/v1/chat",headers=auth,json={"text":"Hello"}).json()["response"])
    def test_demo_requires_persistent_hybrid(self):
        with self.assertRaises(ValueError):create_app(Settings("test-key",allow_provider_demo=True))
    def test_rotation_preserves_other_keys(self):
        with TemporaryDirectory() as folder:
            e,k=Path(folder)/".env",Path(folder)/".env.demo-keys"
            old="oldkey"
            cfg=[{"tenant":"beta","role":"admin","sha256":hashlib.sha256(old.encode()).hexdigest()}]
            e.write_text("DPDP_VAULT_KEY=unchanged\nDPDP_API_KEYS="+json.dumps(cfg)+"\n")
            k.write_text("beta_admin="+old+"\n")
            rotate("beta","admin",e,k)
            new=k.read_text().strip().partition("=")[2]
            self.assertNotEqual(old,new)
            self.assertIn("DPDP_VAULT_KEY=unchanged",e.read_text())
            self.assertIn(hashlib.sha256(new.encode()).hexdigest(),e.read_text())
