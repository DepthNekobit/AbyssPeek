"""見逃し(検査の回避)・フリーズ・誤検知の回帰テスト。"""

import time
import unittest

from src.services.llm_explainer import build_messages, find_injection_markers
from src.services.security_analyzer import _is_shortener, _lookalike_brand, _same_org_domain
from src.usecases.analyze_mail import analyze_mail_text


def authenticated_mail(
    body: str, domain: str = "shop.example.com", content_type: str = "text/html; charset=utf-8",
    subject: str = "hello",
) -> str:
    return (
        f"Received: from mail.{domain} (mail.{domain} [203.0.113.5]) by mx.google.com; "
        "Tue, 1 Dec 2026 10:00:00 +0900\n"
        f"Authentication-Results: mx.google.com; dkim=pass header.d={domain}; "
        f"spf=pass smtp.mailfrom={domain}; dmarc=pass (p=REJECT) header.from={domain}\n"
        f"From: News <news@{domain}>\nTo: a@example.com\nSubject: {subject}\n"
        f"Date: Tue, 1 Dec 2026 10:00:00 +0900\nMessage-ID: <1@{domain}>\n"
        f"MIME-Version: 1.0\nContent-Type: {content_type}\n\n{body}\n"
    )


def titles(raw: str) -> list[str]:
    return [f.title for f in analyze_mail_text(raw).security.findings]


class MicrosoftAuthResultsTests(unittest.TestCase):
    RECEIVED = (
        "Received: from a.example.net (203.0.113.5) by TY2.prod.outlook.com; "
        "Tue, 1 Dec 2026 10:00:00 +0900\n"
    )
    PASS = (
        "Authentication-Results: spf=pass (sender IP is 203.0.113.5) "
        "smtp.mailfrom=amazon.co.jp; dkim=pass (signature was verified) "
        "header.d=amazon.co.jp;dmarc=pass action=none header.from=amazon.co.jp;"
        "compauth=pass reason=100\n"
    )
    FAIL = PASS.replace("=pass", "=fail")
    REST = (
        "From: Amazon <x@amazon.co.jp>\nDate: Tue, 1 Dec 2026 10:00:00 +0900\n"
        "Message-ID: <1@a>\nSubject: hi\n\nhi\n"
    )

    def test_pass_and_fail_are_read_without_authserv_id(self):
        passed = analyze_mail_text(self.RECEIVED + self.PASS + self.REST).security
        failed = analyze_mail_text(self.RECEIVED + self.FAIL + self.REST).security

        self.assertEqual((passed.auth.spf, passed.auth.dkim, passed.auth.dmarc), ("pass",) * 3)
        self.assertEqual(passed.risk_level, "問題なし")
        self.assertEqual(failed.auth.dmarc, "fail")
        self.assertEqual(failed.risk_level, "高")

    def test_forged_lower_headers_do_not_override_failure(self):
        forged_values = "spf=pass; dkim=pass header.d=amazon.co.jp; dmarc=pass header.from=amazon.co.jp\n"
        for authserv_id in ("com; ", "outlook.com; ", ""):
            with self.subTest(authserv_id=authserv_id):
                forged = "Authentication-Results: " + authserv_id + forged_values
                report = analyze_mail_text(self.RECEIVED + self.FAIL + forged + self.REST).security
                self.assertEqual(report.auth.dmarc, "fail")
                self.assertEqual(report.risk_level, "高")

    def test_header_without_authserv_id_is_ignored_for_other_receivers(self):
        received = self.RECEIVED.replace("TY2.prod.outlook.com", "mx.victim.example")
        report = analyze_mail_text(received + self.PASS + self.REST).security

        self.assertIsNone(report.auth.dmarc)

    def test_public_suffix_is_not_the_same_organization(self):
        self.assertFalse(_same_org_domain("com", "mx.example.com"))
        self.assertFalse(_same_org_domain("co.jp", "mx.example.co.jp"))
        self.assertTrue(_same_org_domain("example.co.jp", "mx.example.co.jp"))

    def test_results_inside_comments_are_not_used(self):
        report = analyze_mail_text(
            "Received: from a.example by mx.victim.example; Tue, 1 Dec 2026 10:00:00 +0900\n"
            "Authentication-Results: mx.victim.example; spf=none (dmarc=pass (x) "
            "header.from=amazon.co.jp); dmarc=fail (p=REJECT) header.from=amazon.co.jp\n" + self.REST
        ).security

        self.assertEqual(report.auth.dmarc, "fail")
        self.assertEqual(report.auth.dmarc_policy, "reject")


class EvasionTests(unittest.TestCase):
    PHISH = '<a href="https://evil.example.net/login">https://www.amazon.co.jp/</a>'

    def assert_link_mismatch(self, raw: str):
        self.assertTrue(any("実際のリンク先が異なります" in t for t in titles(raw)))

    def test_named_body_is_still_inspected(self):
        bodies = {
            "root": authenticated_mail(self.PHISH, content_type='text/html; name="a.html"'),
            "named multipart": authenticated_mail(
                f"--B\nContent-Type: text/html\n\n{self.PHISH}\n--B--",
                content_type='multipart/mixed; boundary=B; name="x"',
            ),
        }
        for label, raw in bodies.items():
            with self.subTest(label):
                self.assert_link_mismatch(raw)

    def test_obfuscated_links_are_compared(self):
        for anchor in (
            '<a href="h&#116;tps://evil.example.net/">https://www.amazon.co.jp/</a>',
            '<a href="ht\ntps://evil.example.net/">https://www.amazon.co.jp/</a>',
            '<a href="https://evil.example.net/">www.<b>amazon</b>.co.jp</a>',
            '<a href="https://evil.example.net/">www.ama&#8203;zon.co.jp</a>',
            '<a title=">" href="https://evil.example.net/">www.amazon.co.jp</a>',
            '<a href="https://evil.example.net/">www.amazon.co.jp',
            '<a title="href=\'https://www.amazon.co.jp/\'" href="https://evil.example.net/">'
            "https://www.amazon.co.jp/</a>",
            '<a title="&quot; href=&quot;https://www.amazon.co.jp/" href="https://evil.example.net/">'
            "https://www.amazon.co.jp/</a>",
            '<a data-href="https://www.amazon.co.jp/" href="https://evil.example.net/">'
            "https://www.amazon.co.jp/</a>",
        ):
            with self.subTest(anchor):
                self.assert_link_mismatch(authenticated_mail(anchor))

    def test_active_content_is_judged_by_real_attributes(self):
        for body, expected in (
            ('<img/onerror=alert(1) src=x>', True),
            ('<a href="java\nscript:alert(1)">x</a>', True),
            ('<p title="x onclick= href=javascript:">x</p>', False),
            ('<form action="https://evil.example.net/">', True),
            ('<form title="action=//x" action="/local">', False),
        ):
            with self.subTest(body):
                risky = analyze_mail_text(authenticated_mail(body)).security.risk_level == "高"
                self.assertEqual(risky, expected)

    def test_html_attachment_is_reported(self):
        for name in ("invoice.html", "invoice.HTM", "logo.svg"):
            with self.subTest(name):
                raw = authenticated_mail(
                    "--B\nContent-Type: text/plain\n\nhi\n--B\nContent-Type: application/octet-stream\n"
                    f'Content-Disposition: attachment; filename="{name}"\n\nx\n--B--',
                    content_type="multipart/mixed; boundary=B",
                )
                self.assertTrue(any("Web ページ形式の添付" in t for t in titles(raw)))

    def test_origin_uses_the_recorded_ip_instead_of_claimed_one(self):
        cases = {
            "from 8.8.8.8 (unknown [203.0.113.5])": "203.0.113.5",
            "from [8.8.8.8] (unknown [203.0.113.5])": "203.0.113.5",
            "from x.example (8.8.8.8.evil.example [203.0.113.5])": "203.0.113.5",
            "from x.example (HELO 8.8.8.8) (203.0.113.5)": "203.0.113.5",
            "from [203.0.113.5] (helo=[8.8.8.8])": "203.0.113.5",
            "from a.example.net (203.0.113.5)": "203.0.113.5",
            "from a.example.net [203.0.113.5]": "203.0.113.5",
        }
        for clause, expected in cases.items():
            with self.subTest(clause):
                raw = f"Received: {clause} by mx.example.jp; Tue, 1 Dec 2026 10:00:00 +0900\n\nx"
                self.assertEqual(analyze_mail_text(raw).security.origin.ip, expected)


class RobustInputTests(unittest.TestCase):
    def test_malformed_headers_do_not_abort_analysis(self):
        for name in ("From", "To", "Cc", "Reply-To"):
            with self.subTest(name):
                result = analyze_mail_text(f"{name}: a, :\nSubject: test\n\nhttps://192.0.2.1/")
                self.assertEqual(result.decoded.first_header("Subject"), "test")
                self.assertEqual(result.security.risk_level, "高")

    def test_leading_blank_lines_do_not_hide_headers(self):
        result = analyze_mail_text("\n \r\n" + authenticated_mail("x"))
        self.assertEqual(result.decoded.first_header("Subject"), "hello")

    def test_raw_iso2022jp_text_is_decoded(self):
        text = "本人確認のお願い"
        escaped = text.encode("iso-2022-jp").decode("ascii")
        result = analyze_mail_text(
            f"Subject: {escaped}\nContent-Type: text/plain; charset=iso-2022-jp\n\n{escaped}\n{escaped}"
        )
        self.assertEqual(result.decoded.first_header("Subject"), text)
        self.assertEqual(result.decoded.body_text, f"{text}\n{text}")

    def test_header_urls_are_defanged_only_when_enabled(self):
        raw = "From: https://evil.example/ <taro.yamada@example.com>\nSubject: https://evil.example/\n\nx"
        defanged = analyze_mail_text(raw).decoded_text
        self.assertNotIn("https://", defanged)
        self.assertIn("taro.yamada@example.com", defanged)
        self.assertIn("https://evil.example/", analyze_mail_text(raw, defang_urls=False).decoded_text)

    def test_hostile_repetition_finishes_quickly(self):
        size = 100_000
        bodies = {
            unit: authenticated_mail(unit * (size // len(unit)))
            for unit in (
                "<script>", "<script", "</script", "<a href=x>", '<a href="', "<a href='x\" ", "<a b=\"c' d='e", "<a " + "b=' " * 5, "<a ",
                "<form ", "<meta ", "<", "<!--", "&lt;", "1", "a.", "a-", "http://", "ignore ",
            )
        }
        long_value = "a-" * (size // 2)
        bodies["display"] = f"From: {long_value} <x@example.com>\n\nx"
        bodies["received"] = f"Received: from x ({long_value}) by mx.example.jp; x\n\nx"
        bodies["auth"] = "Authentication-Results: " + "(" * size + "\n\nx"
        for label, raw in bodies.items():
            with self.subTest(label):
                started = time.perf_counter()
                result = analyze_mail_text(raw)
                find_injection_markers(result)
                build_messages(result)
                self.assertLess(time.perf_counter() - started, 5)


class FalsePositiveTests(unittest.TestCase):
    def test_ordinary_hosts_are_not_brand_lookalikes(self):
        for host in (
            "m.media-amazon.com", "fonts.googleapis.com", "www.google.co.jp", "www.amazon.de",
            "pineapple.example.com", "repository.example.com", "www.amazon.co.jp",
        ):
            with self.subTest(host):
                self.assertIsNone(_lookalike_brand(host))

    def test_brand_lookalikes_are_still_detected(self):
        for host in (
            "amazon-login.example", "myamazon.example", "amaz0n.example", "paypa1.example",
            "appleid.example", "apple.com.evil.example", "app1e-support.example",
            "amazon-login.s3.amazonaws.com", "www.google.co.jp.evil.example",
        ):
            with self.subTest(host):
                self.assertIsNotNone(_lookalike_brand(host))

    def test_short_legitimate_domains_are_not_shorteners(self):
        for host, path in (("note.com", "/a"), ("ntt.com", "/"), ("x.com", "/example"), ("ups.com", "/Track")):
            with self.subTest(host):
                self.assertFalse(_is_shortener(host, path))
        for host, path in (("bit.ly", "/x"), ("ab1.cc", "/x7Kp2"), ("zz.gl", "/aBcDe")):
            with self.subTest(host):
                self.assertTrue(_is_shortener(host, path))

    def test_image_link_is_not_a_link_mismatch(self):
        report = analyze_mail_text(authenticated_mail(
            '<a href="https://shop.example.com/x"><img src="https://cdn.example.net/a.png"></a>'
        )).security
        self.assertEqual(report.risk_level, "問題なし")

    def test_repeated_links_to_one_host_are_scored_once(self):
        report = analyze_mail_text(authenticated_mail(
            " ".join(f"https://bit.ly/{i}" for i in range(5)), content_type="text/plain"
        )).security
        self.assertEqual(report.risk_score, 15)

    def test_authenticated_newsletter_is_not_high_risk(self):
        body = "◆ポイントプレゼント◆ 今だけ!! 抽選!! ◆◆◆◆ 5,000円 " + " ".join(
            f"https://shop.example.com/{i}" for i in range(6)
        )
        raw = authenticated_mail(body, content_type="text/plain; charset=utf-8")
        self.assertNotEqual(analyze_mail_text(raw).security.risk_level, "高")
        self.assertEqual(
            analyze_mail_text(raw.replace("=pass", "=none")).security.risk_level, "高"
        )

    def test_escaped_html_shown_as_text_is_not_active_content(self):
        self.assertFalse(any("JavaScript" in t for t in titles(authenticated_mail("&lt;script&gt;"))))


if __name__ == "__main__":
    unittest.main()
