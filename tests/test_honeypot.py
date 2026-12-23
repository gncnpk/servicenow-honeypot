import unittest
from servicenow_honeypot import classify

class ClassifyTests(unittest.TestCase):
    def test_reflection_probe_likely(self):
        tags, likely = classify("/xmlhttp.do?sysparm_processor=GlideScriptableFilter", "class=java.lang.Runtime", {})
        self.assertTrue(likely)
        self.assertIn("reflection-or-script", tags)
    def test_login_not_likely(self):
        tags, likely = classify("/login.do", "", {"User-Agent": "Mozilla"})
        self.assertFalse(likely)
    def test_ai_script_likely(self):
        tags, likely = classify("/api/now/ai/agent", "gs.info('marker')", {})
        self.assertTrue(likely)

if __name__ == "__main__":
    unittest.main()
