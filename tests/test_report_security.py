import unittest

from cloudhunter.report_generator import ReportGenerator


class ReportHtmlSafetyTests(unittest.TestCase):
    def test_escapes_untrusted_report_fields_and_disables_scripts(self):
        payload = "<script>alert(1)</script>"
        results = [
            {
                "provider": payload,
                "config_file": payload,
                "total_findings": 1,
                "by_severity": {"HIGH": 1},
                "security_grade": "A",
                "total_score": 5,
                "findings": [
                    {
                        "severity": "HIGH",
                        "title": payload,
                        "resource": payload,
                        "category": payload,
                    }
                ],
            }
        ]
        attack_paths = [
            {
                "severity": "HIGH",
                "title": payload,
                "description": payload,
                "nodes": [
                    {"step": payload, "action": payload, "technique": payload}
                ],
                "mitigations": [payload],
                "mitre_techniques": [payload],
            }
        ]
        compliance = {
            payload: {
                "framework": payload,
                "compliance_score": 90,
                "passed": 1,
                "total_controls": 1,
            }
        }
        comparison = {
            "config1": {"label": payload, "grade": "F"},
            "config2": {"label": payload, "grade": "A"},
            "categories": {
                payload: {
                    "insecure_count": 1,
                    "secure_count": 0,
                    "improvement": payload,
                }
            },
        }

        report = ReportGenerator()._build_html(
            results, attack_paths, compliance, comparison
        )

        self.assertNotIn(payload, report)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", report)
        self.assertIn("script-src 'none'", report)


if __name__ == "__main__":
    unittest.main()
