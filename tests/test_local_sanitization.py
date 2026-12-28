"""Tests for local per-call sanitization and pseudonymization (#63)."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import threading
import unittest

from qasensei_v2.common import QAError
from qasensei_v2.planner import (
    BUILTIN_SANITIZER_ID,
    LocalPseudonymVault,
    call_stage_model,
    register_sanitizer_backend,
    resolve_sanitizer,
    resolve_stage_route,
)
from qasensei_v2.planner.routing import PLANNER_CONFIG_SCHEMA


def _subject():
    return {
        "repo": "malsabbagh/example",
        "base": "1" * 40,
        "head": None,
        "source_id": "story-san-1",
        "content_sha256": "a" * 64,
    }


def _synth_secrets():
    # Built dynamically so push protection scanners never match literal secrets.
    return {
        "api_key": "ghp_" + "A1b2C3d4" * 4 + "XyZ9",
        "openai_key": "sk-" + "proj-" + "Q9w8E7r6" * 3,
        "email": "alice.qa@example.invalid",
        "phone": "415-555-0199",
        "ssn": "123-45-6789",
        "conn": "postgres://qauser:" + "Sup3rP4ss" + "@db.internal:5432/app",
        "pem": (
            "-----BEGIN " + "PRIVATE KEY-----\n"
            + "MIIBVwIBADANBgkqhkiG9w0BAQEF"
            + "\n-----END " + "PRIVATE KEY-----"
        ),
        "raw_secret_val": "very-secret-container-value-991",
    }


class _CapturingHandler(BaseHTTPRequestHandler):
    captured = []
    responses = []

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        self.__class__.captured.append(
            {"path": self.path, "headers": dict(self.headers), "body": body}
        )
        content = self.__class__.responses.pop(0) if self.__class__.responses else '{"ok":true}'
        payload = json.dumps({
            "model": "stub-local",
            "message": {"content": content},
            "prompt_eval_count": 10,
            "eval_count": 5,
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        return


class LocalSanitizationTests(unittest.TestCase):
    def test_exact_outbound_http_request_sanitized_across_initial_and_repair(self):
        secrets = _synth_secrets()
        _CapturingHandler.captured = []
        _CapturingHandler.responses = [
            json.dumps({"bad": True}),  # forces 1 bounded repair call
            json.dumps({"ok": True}),   # succeeds on repair
        ]
        server = HTTPServer(("127.0.0.1", 0), _CapturingHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            cfg = {
                "schema": PLANNER_CONFIG_SCHEMA,
                "default_route": {
                    "provider": "local-ollama",
                    "model": "stub-local",
                    "base_url": f"http://127.0.0.1:{port}/api",
                    "timeout_seconds": 10,
                    "max_repair_attempts": 1,
                },
            }
            route = resolve_stage_route(cfg, "acceptance", env={})
            out = call_stage_model(
                stage="acceptance",
                request_id="req-san-1",
                operation_id="op-san-1",
                attempt_id="att-san-1",
                subject=_subject(),
                route=route,
                system_prompt=f"Analyze story for {secrets['email']} using {secrets['api_key']}.",
                qualified_skill_texts=[f"Skill ref mentions {secrets['openai_key']} and {secrets['email']}."],
                projected_input={
                    "description": (
                        f"Contact {secrets['email']} at {secrets['phone']}, SSN {secrets['ssn']}, "
                        f"db {secrets['conn']}, key {secrets['pem']}"
                    ),
                    "repeat_email": secrets["email"],
                    "credentials": {"nested": secrets["raw_secret_val"]},
                },
                payload_schema="sensei.qa.test/1.0",
                prompt_version="test/1.0",
                validator=lambda o: o if o.get("ok") is True else (_ for _ in ()).throw(
                    QAError(f"missing ok near {secrets['api_key']}", code="missing_ok")
                ),
                mode="live",
            )
            # Continues with sanitized remainder; does NOT hold due to detection
            self.assertEqual(out["status"], "completed")
            self.assertEqual(out["route"]["calls"], 2)
            self.assertEqual(out["route"]["repair_attempts"], 1)
            self.assertEqual(out["sanitization"]["status"], "applied")
            self.assertEqual(out["sanitization"]["sanitizer_id"], BUILTIN_SANITIZER_ID)
            self.assertGreater(out["sanitization"]["replacements_count"], 0)
            self.assertEqual(out["sanitization"]["fields_replaced_count"], 2)  # 1 per attempt

            # Zero original secrets in ANY outbound HTTP body, header, or exported receipt
            self.assertEqual(len(_CapturingHandler.captured), 2)
            receipt_blob = json.dumps(out)
            for label, secret_val in secrets.items():
                self.assertNotIn(secret_val, receipt_blob, f"leaked {label} into receipt")
                for req in _CapturingHandler.captured:
                    self.assertNotIn(secret_val, req["body"], f"leaked {label} into HTTP body")
                    self.assertNotIn(secret_val, json.dumps(req["headers"]), f"leaked {label} into headers")

            # Verify consistent task-scoped placeholders across repeated email occurrences
            first_req_body = _CapturingHandler.captured[0]["body"]
            second_req_body = _CapturingHandler.captured[1]["body"]
            self.assertIn("[EMAIL_1]", first_req_body)
            self.assertNotIn("[EMAIL_2]", first_req_body)
            self.assertIn("[REDACTED_FIELD:CREDENTIALS_1]", first_req_body)
            # Repair diagnostic is present and sanitized on retry attempt
            self.assertIn("repair_diagnostic", second_req_body)
            self.assertNotIn(secrets["api_key"], second_req_body)
        finally:
            server.shutdown()
            server.server_close()

    def test_clean_input_reports_clean_status(self):
        route = resolve_stage_route(
            {
                "schema": PLANNER_CONFIG_SCHEMA,
                "default_route": {"provider": "local-ollama", "model": "m", "max_repair_attempts": 0},
            },
            "acceptance",
            env={},
        )
        out = call_stage_model(
            stage="acceptance",
            request_id="req-clean",
            operation_id="op-clean",
            attempt_id="att-clean",
            subject=_subject(),
            route=route,
            system_prompt="Return JSON.",
            projected_input={"story_id": "S-1", "title": "Trim blank titles"},
            payload_schema="sensei.qa.test/1.0",
            prompt_version="test/1.0",
            validator=lambda x: x,
            transport_fn=lambda r, m: ('{"ok":true}', "m", {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2, "cost_usd": None, "known": True}),
            mode="mock",
        )
        self.assertEqual(out["sanitization"]["status"], "clean")
        self.assertEqual(out["sanitization"]["replacements_count"], 0)
        self.assertEqual(out["sanitization"]["fields_replaced_count"], 0)

    def test_fail_closed_when_sanitizer_unavailable_or_errors(self):
        with self.assertRaises(QAError) as ctx:
            resolve_sanitizer("daybreak-missing/99")
        self.assertEqual(ctx.exception.code, "sanitization_unavailable")

        transport_called = False

        def never_call(route, messages):
            nonlocal transport_called
            transport_called = True
            return ('{"ok":true}', "m", {"input_tokens": None, "output_tokens": None, "total_tokens": None, "cost_usd": None, "known": False})

        def broken_sanitizer(packet):
            raise RuntimeError("boom")

        route = resolve_stage_route(
            {
                "schema": PLANNER_CONFIG_SCHEMA,
                "default_route": {"provider": "local-ollama", "model": "m", "max_repair_attempts": 0},
            },
            "acceptance",
            env={},
        )
        with self.assertRaises(QAError) as ctx:
            call_stage_model(
                stage="acceptance",
                request_id="req-fail",
                operation_id="op-fail",
                attempt_id="att-fail",
                subject=_subject(),
                route=route,
                system_prompt="sys",
                projected_input={"story_id": "S-1"},
                payload_schema="sensei.qa.test/1.0",
                prompt_version="test/1.0",
                validator=lambda x: x,
                sanitizer=broken_sanitizer,
                require_sanitizer=True,
                transport_fn=never_call,
                mode="mock",
            )
        self.assertEqual(ctx.exception.code, "sanitization_failed")
        self.assertFalse(transport_called)

    def test_vault_repr_hides_originals_and_daybreak_seam_works(self):
        vault = LocalPseudonymVault(task_id="t-1")
        tok = vault.placeholder("SECRET", "do-not-expose-123")
        self.assertEqual(tok, "[SECRET_1]")
        self.assertEqual(vault.placeholder("SECRET", "do-not-expose-123"), tok)
        self.assertNotIn("do-not-expose-123", repr(vault))

        class FakeDaybreak:
            sanitizer_id = "daybreak-local-test/1"
            sanitizer_version = "0.1.0"

            def sanitize_packet(self, packet, *, vault=None):
                return (
                    {**packet, "projected_input": {"masked": True}},
                    {
                        "policy_id": "daybreak/1.0",
                        "sanitizer_id": self.sanitizer_id,
                        "sanitizer_version": self.sanitizer_version,
                        "categories_checked": ["custom_daybreak"],
                        "replacements_count": 1,
                        "fields_replaced_count": 0,
                        "status": "applied",
                    },
                )

        register_sanitizer_backend("daybreak-local-test/1", FakeDaybreak)
        fn = resolve_sanitizer("daybreak-local-test/1")
        san, summary = fn({"projected_input": {"x": 1}})
        self.assertEqual(san["projected_input"], {"masked": True})
        self.assertEqual(summary["sanitizer_id"], "daybreak-local-test/1")

    def test_hex_digests_preserved_while_credit_cards_redacted(self):
        from qasensei_v2.planner.sanitizer import BuiltinLocalSanitizer

        sanitizer = BuiltinLocalSanitizer()
        digests = {
            "mid": "a" + "4111111111111111" + "b" + "0" * 46,
            "start": "4111111111111111" + "a" + "0" * 47,
            "end": "0" * 47 + "a" + "4111111111111111",
        }
        san, summary = sanitizer.sanitize_packet({"projected_input": digests})
        self.assertEqual(san["projected_input"], digests)
        self.assertEqual(summary["status"], "clean")
        self.assertEqual(summary["replacements_count"], 0)

        cards = {
            "bare": "4111111111111111",
            "spaced": "4111 1111 1111 1111",
            "hyphenated": "4111-1111-1111-1111",
            "colon": "card:4111111111111111",
            "equals": "cc=4111-1111-1111-1111",
        }
        san_cards, card_summary = sanitizer.sanitize_packet({"projected_input": cards})
        self.assertEqual(card_summary["status"], "applied")
        self.assertEqual(card_summary["replacements_count"], len(cards))
        for key, raw in cards.items():
            self.assertNotIn("4111", san_cards["projected_input"][key], f"failed to redact {key}: {raw}")
            self.assertIn("[CREDIT_CARD_", san_cards["projected_input"][key])


if __name__ == "__main__":
    unittest.main()
