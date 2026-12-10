"""
Post-deployment live security verification script for TrustVault.

Verifies G1-G5 security guarantees, private storage isolation, and database
persistence across redeployments against any running TrustVault URL.

Usage:
  python scripts/verify_deployed_security.py --base-url https://your-app.onrender.com
  python scripts/verify_deployed_security.py --base-url https://your-app.onrender.com --check-persistence-doc <DOC_UUID> --email <OWNER_EMAIL> --password <OWNER_PASS>
"""

import argparse
import hashlib
import secrets
import sys

import httpx


def _register_or_login(
    client: httpx.Client, email: str, full_name: str, password: str
) -> tuple[str, str]:
    reg = client.post(
        "/api/auth/register",
        json={"email": email, "full_name": full_name, "password": password},
    )
    if reg.status_code == 201:
        data = reg.json()
        return data["user"]["id"], data["csrf_token"]
    if reg.status_code == 409:
        login = client.post(
            "/api/auth/login",
            json={"email": email, "password": password},
        )
        assert login.status_code == 200, f"Login failed: {login.status_code} {login.text}"
        data = login.json()
        return data["user"]["id"], data["csrf_token"]
    raise AssertionError(f"Unexpected registration status: {reg.status_code} {reg.text}")


def run_full_deployed_verification(base_url: str) -> None:
    suffix = secrets.token_hex(4)
    password = f"TvVerify!{secrets.token_hex(6)}"
    email_a = f"verify_a_{suffix}@example.com"
    email_b = f"verify_b_{suffix}@example.com"

    with httpx.Client(base_url=base_url, timeout=20.0) as client_a, httpx.Client(
        base_url=base_url, timeout=20.0
    ) as client_b:
        # 0. Readiness & Public Exposure Probes
        ready = client_a.get("/api/health/ready")
        assert ready.status_code == 200 and ready.json().get("status") == "ready", (
            f"Readiness check failed: {ready.status_code} {ready.text}"
        )
        for hidden in ("/private_storage", "/.env", "/.git/config"):
            probe = client_a.get(hidden)
            assert probe.status_code in (404, 403), f"Unexpected exposure on {hidden}: {probe.status_code}"

        # Register two isolated users
        user_a_id, csrf_a = _register_or_login(client_a, email_a, "Verify Owner", password)
        user_b_id, csrf_b = _register_or_login(client_b, email_b, "Verify Recipient", password)

        # Upload private document
        payload = f"TrustVault Deployed Verification {suffix}".encode("utf-8")
        up = client_a.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf_a},
            data={"title": f"Deploy Verify {suffix}"},
            files={"file": ("verify.txt", payload, "text/plain")},
        )
        assert up.status_code == 201, f"Upload failed: {up.status_code} {up.text}"
        doc = up.json()
        doc_id = doc["id"]
        assert doc["sha256_fingerprint"] == hashlib.sha256(payload).hexdigest()
        assert "storage_key" not in doc

        # G1: Unauthorized access fails
        assert client_b.get(f"/api/documents/{doc_id}").status_code == 403
        assert client_b.get(f"/api/documents/{doc_id}/preview").status_code == 403
        assert client_b.get(f"/api/documents/{doc_id}/download").status_code == 403

        # G3: VIEW permission allows preview, blocks download
        sh_view = client_a.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": csrf_a},
            json={"recipient_id": user_b_id, "permission": "VIEW"},
        )
        assert sh_view.status_code == 201
        share_view_id = sh_view.json()["id"]

        prev = client_b.get(f"/api/documents/{doc_id}/preview?watermark=true")
        assert prev.status_code == 200 and email_b.encode("utf-8") in prev.content
        assert client_b.get(f"/api/documents/{doc_id}/download").status_code == 403

        # G4: Non-owner cannot share, revoke, or delete
        assert (
            client_b.post(
                f"/api/documents/{doc_id}/shares",
                headers={"X-CSRF-Token": csrf_b},
                json={"recipient_id": user_a_id, "permission": "DOWNLOAD"},
            ).status_code
            == 403
        )
        assert (
            client_b.post(
                f"/api/documents/{doc_id}/shares/{share_view_id}/revoke",
                headers={"X-CSRF-Token": csrf_b},
            ).status_code
            == 403
        )
        assert (
            client_b.delete(
                f"/api/documents/{doc_id}",
                headers={"X-CSRF-Token": csrf_b},
            ).status_code
            == 403
        )

        # G2: Immediate revocation blocks subsequent view/download/range
        rev = client_a.post(
            f"/api/documents/{doc_id}/shares/{share_view_id}/revoke",
            headers={"X-CSRF-Token": csrf_a},
        )
        assert rev.status_code == 200
        assert client_b.get(f"/api/documents/{doc_id}/preview").status_code == 403
        assert (
            client_b.get(
                f"/api/documents/{doc_id}/preview", headers={"Range": "bytes=0-4"}
            ).status_code
            == 403
        )
        assert client_b.get(f"/api/documents/{doc_id}/download").status_code == 403

        # G5: Audit integrity verification & mutation rejection
        assert client_a.delete("/api/audit/events").status_code == 405
        verify = client_a.get("/api/audit/verify")
        assert verify.status_code == 200
        assert verify.json()["is_valid"] is True, f"Audit integrity failed: {verify.json()}"

        print(
            "DEPLOYED SECURITY VERIFICATION PASSED (G1-G5 & public isolation).\n"
            f"To verify persistence after redeployment, re-run with:\n"
            f"  --check-persistence-doc {doc_id} --email {email_a} --password {password}"
        )


def check_persistence_after_redeploy(
    base_url: str, doc_id: str, email: str, password: str
) -> None:
    with httpx.Client(base_url=base_url, timeout=20.0) as client:
        login = client.post(
            "/api/auth/login",
            json={"email": email, "password": password},
        )
        assert login.status_code == 200, f"Post-redeploy login failed: {login.status_code}"
        meta = client.get(f"/api/documents/{doc_id}")
        assert meta.status_code == 200, f"Post-redeploy document metadata missing: {meta.status_code}"
        dl = client.get(f"/api/documents/{doc_id}/download")
        assert dl.status_code == 200, f"Post-redeploy private file missing: {dl.status_code}"
        verify = client.get("/api/audit/verify")
        assert verify.status_code == 200 and verify.json()["is_valid"] is True
        print("POST-REDEPLOY PERSISTENCE & AUDIT INTEGRITY PASSED.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify live TrustVault deployment security.")
    parser.add_argument("--base-url", required=True, help="Deployed TrustVault URL (e.g. https://trustvault.onrender.com)")
    parser.add_argument("--check-persistence-doc", default=None, help="Document UUID created prior to redeploy")
    parser.add_argument("--email", default=None, help="Owner email for persistence check")
    parser.add_argument("--password", default=None, help="Owner password for persistence check")
    args = parser.parse_args()

    base_url = args.base_url.rstrip("/")
    if args.check_persistence_doc:
        if not args.email or not args.password:
            print("--email and --password are required with --check-persistence-doc", file=sys.stderr)
            return 2
        check_persistence_after_redeploy(
            base_url, args.check_persistence_doc, args.email, args.password
        )
    else:
        run_full_deployed_verification(base_url)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
